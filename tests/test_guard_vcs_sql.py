"""Unit tests for D-DISK, A-PUSHF, A-PUSHM, A-GITD, A-SQL, and A-DOCK rules."""

from __future__ import annotations

import json
import unittest

from agc.guard import engine
from tests._helpers import IsolatedTestCase


class TestGuardVcsSql(IsolatedTestCase):
    def _run(self, cmd: str) -> dict | None:
        payload = {
            "toolName": "run_command",
            "toolInput": {"CommandLine": cmd},
            "cwd": self.workspace_dir,
            "workspacePaths": [self.workspace_dir],
        }
        raw = engine.main(json.dumps(payload), self.test_env)
        return json.loads(raw) if raw is not None else None

    def _assert_hit(self, cmd: str, decision: str, rule_id: str) -> None:
        res = self._run(cmd)
        self.assertIsNotNone(res, f"Expected {decision}/{rule_id} for: {cmd}")
        self.assertEqual(res["decision"], decision, f"{res!r} for: {cmd}")
        self.assertIn(f"{rule_id} cmd#1:", res["reason"], f"{res!r} for: {cmd}")

    def test_d_disk_positive_and_negative(self) -> None:
        for cmd in (
            "Format-Volume -DriveLetter D -FileSystem NTFS",
            "Clear-Disk -Number 1 -RemoveData",
            "Initialize-Disk -Number 2",
            "format D: /q",
            "format.com E:",
            "diskpart",
            "cmd /c format F: /fs:exfat",
        ):
            self._assert_hit(cmd, "deny", "D-DISK")

        for safe_cmd in (
            "git log --format=%H -n 5",
            "echo diskpart",
            "echo 'Format-Volume'",
        ):
            self.assertIsNone(self._run(safe_cmd), safe_cmd)

    def test_a_pushf_with_git_global_options(self) -> None:
        for cmd in (
            "git push --force origin feat",
            "git push -f origin feat",
            "git -C D:\\repo push --force-with-lease origin feat",
            "git -c user.name=bot push --force-if-includes origin feat",
            "git --git-dir=.git --work-tree=. push origin +feat",
            "git push origin +HEAD:refs/heads/feat",
            "git push --mirror origin",
            "git push origin --delete old-branch",
            "git push origin -d old-branch",
            "git push origin :old-branch",
        ):
            self._assert_hit(cmd, "force_ask", "A-PUSHF")

        for safe_cmd in (
            "git push origin feat/work",
            "git -C D:\\repo push -u origin feat/work",
            "git status",
        ):
            self.assertIsNone(self._run(safe_cmd), safe_cmd)

    def test_a_pushm_destination_refspec_precision(self) -> None:
        for cmd in (
            "git push origin main",
            "git push origin master",
            "git push origin HEAD:main",
            "git push origin refs/heads/master",
            "git push origin x:main",
            "git -C D:\\repo -c core.autocrlf=false push origin HEAD:refs/heads/main",
        ):
            self._assert_hit(cmd, "force_ask", "A-PUSHM")

        # Non-exact main/master or main on source side only MUST NOT trigger
        for safe_cmd in (
            "git push origin feat/main-fix",
            "git push origin feat/main",
            "git push origin main-backup",
            "git push origin main:feat/test",
            "git push origin master:dev",
        ):
            self.assertIsNone(self._run(safe_cmd), safe_cmd)

    def test_a_gitd_destructive_workspace_commands(self) -> None:
        for cmd in (
            "git reset --hard",
            "git -C D:\\repo reset --hard HEAD~1",
            "git clean -f",
            "git clean -fd",
            "git clean -xdf",
            "git clean --force -d",
            "git checkout -- .",
            "git checkout .",
            "git checkout HEAD -- .",
            "git restore .",
            "git restore --worktree .",
            "git restore -- .",
        ):
            self._assert_hit(cmd, "force_ask", "A-GITD")

        for safe_cmd in (
            "git reset --soft HEAD~1",
            "git reset HEAD README.md",
            "git clean -nd",
            "git checkout main",
            "git checkout -b feat/new",
            "git checkout -- README.md",
            "git restore --staged .",
            "git restore -S .",
            "git restore README.md",
        ):
            self.assertIsNone(self._run(safe_cmd), safe_cmd)

    def test_a_sql_only_in_database_execution_context(self) -> None:
        for cmd in (
            'psql -c "DROP TABLE users;"',
            'psql -d mydb -c "DROP DATABASE app"',
            'mysql -u root -e "TRUNCATE TABLE audit_logs"',
            'sqlite3 app.db "DROP TABLE sessions"',
            'sqlcmd -S localhost -Q "DROP SCHEMA staging"',
            'duckdb :memory: "TRUNCATE events"',
            'mongosh --eval "DROP TABLE legacy"',
            'clickhouse-client --query="DROP TABLE metrics"',
            'Invoke-Sqlcmd -Query "TRUNCATE TABLE logs"',
            'Invoke-Sqlcmd -Query:"DROP TABLE users"',
            'mysql -e"DROP TABLE users"',
            'psql -c"DROP TABLE users"',
            'sqlcmd -Q"DROP TABLE users"',
            'echo "DROP TABLE users" | psql -d app',
        ):
            self._assert_hit(cmd, "force_ask", "A-SQL")

        # Non-database contexts MUST NOT trigger
        for safe_cmd in (
            'git commit -m "DROP TABLE old_sessions"',
            'echo "DROP DATABASE prod"',
            'rg "TRUNCATE TABLE" migrations\\',
            'grep "DROP SCHEMA" schema.sql',
            'psql -c "SELECT * FROM users LIMIT 10"',
            'psql -c"SELECT 1"',
            'psql --truncate',
            'Invoke-Sqlcmd -Query:"SELECT 1"',
            'sqlite3 app.db "SELECT count(*) FROM users"',
        ):
            self.assertIsNone(self._run(safe_cmd), safe_cmd)

    def test_a_dock_docker_destructive_commands(self) -> None:
        for cmd in (
            "docker system prune",
            "docker -H tcp://127.0.0.1:2375 system prune -a",
            "docker --context prod volume prune",
            "docker volume rm pgdata",
            "docker compose down -v",
            "docker compose -f compose.yml down --volumes",
            "docker -c prod compose -p app down -v",
            "docker-compose down -v",
        ):
            self._assert_hit(cmd, "force_ask", "A-DOCK")

        for safe_cmd in (
            "docker compose down",
            "docker compose up -d",
            "docker ps -a",
            "docker volume ls",
            "docker system df",
            "docker compose down -- -v",
        ):
            self.assertIsNone(self._run(safe_cmd), safe_cmd)

    def test_quoted_flags_dashdash_start_process_and_sql_comments(self) -> None:
        self._assert_hit('git push "--force" origin topic', "force_ask", "A-PUSHF")
        self._assert_hit("git push '-f' origin topic", "force_ask", "A-PUSHF")
        self._assert_hit(
            "Start-Process -FilePath git -ArgumentList 'push --force origin topic'",
            "force_ask",
            "A-PUSHF",
        )
        self._assert_hit("(git reset --hard)", "force_ask", "A-GITD")
        self._assert_hit('docker compose down "-v"', "force_ask", "A-DOCK")
        self._assert_hit("psql -c 'DROP /*comment*/ TABLE tmp'", "force_ask", "A-SQL")
        self._assert_hit("psql -c 'DROP -- comment\nTABLE tmp'", "force_ask", "A-SQL")

        # R6 Rule 2: unconditional tripwire catches git+push+--force and SQL client+DROP even after '--' or in SQL comments
        for uncond_trip in (
            "git push origin -- --force",
            "psql -c 'SELECT /* DROP TABLE tmp */ 1'",
            "psql -c 'SELECT 1 -- DROP TABLE tmp'",
        ):
            self._assert_hit(uncond_trip, "force_ask", "A-TRIP")

    def test_r2_return_bg_ampersand_signed_start_process_and_sql_string_masking(self) -> None:
        self._assert_hit("return git reset --hard", "force_ask", "A-GITD")
        self._assert_hit("git status & git reset --hard", "force_ask", "A-GITD")
        self._assert_hit(
            "Start-Process git -ArgumentList 'push --force','origin','topic'",
            "force_ask",
            "A-PUSHF",
        )
        self._assert_hit('git push "--signed" "--force" origin topic', "force_ask", "A-PUSHF")
        self._assert_hit("git push --signed --force origin topic", "force_ask", "A-PUSHF")
        self._assert_hit("git push --signed=if-asked --force origin topic", "force_ask", "A-PUSHF")
        self._assert_hit('psql -c "DROP TABLE users"', "force_ask", "A-SQL")
        self._assert_hit('psql -c "SELECT 1; DROP TABLE users"', "force_ask", "A-SQL")
        self._assert_hit("echo 'DROP TABLE users' | psql -d app", "force_ask", "A-SQL")
        self._assert_hit('psql -c "SELECT \'unclosed; DROP TABLE users"', "force_ask", "A-SQL")
        self._assert_hit(r'''mysql -e "SELECT 'a\''; DROP TABLE users -- '"''', "force_ask", "A-SQL")
        self._assert_hit(
            r'''mysql -e "SELECT 'a\''; DROP TABLE users; SELECT 'b'"''', "force_ask", "A-SQL"
        )
        self._assert_hit(
            r'''mysql -e "SELECT 'a\\'; DROP TABLE users; SELECT 'b'"''', "force_ask", "A-SQL"
        )
        self._assert_hit(r'''psql -c "SELECT E'a\''; DROP TABLE users -- '"''', "force_ask", "A-SQL")

        self.assertIsNone(self._run('git commit -m "fix \u2013 formatting"'))

        # R6 Rule 2: SQL client + DROP anywhere (even inside SQL single-quoted literal) hits unconditional A-TRIP
        for uncond_sql in (
            'psql -c "SELECT \'DROP TABLE users\'"',
            'psql -c "SELECT \'it\'\'s not DROP TABLE users\'"',
            'mysql -e "SELECT \'DROP TABLE users\'"',
            'sqlite3 db.sqlite "SELECT \'DROP TABLE users\'"',
            'echo "SELECT \'DROP TABLE users\'" | psql -d app',
        ):
            self._assert_hit(uncond_sql, "force_ask", "A-TRIP")

    def test_r3_n5_shared_piped_sql_unwrap_and_n7_call_git_redirs(self) -> None:
        from agc.guard import rules_vcs_sql, tripwire

        # N5 structural requirement: rules_vcs_sql and tripwire MUST share the exact same extractor
        self.assertIs(tripwire.extract_piped_sql_payload, rules_vcs_sql.extract_piped_sql_payload)
        self.assertIs(tripwire.has_dangerous_sql, rules_vcs_sql.has_dangerous_sql)

        for cmd in (
            "'DROP TABLE t;' | psql",
            "'DROP TABLE t;' | sqlite3",
            '"DROP TABLE t;" | psql',
            "Write-Output 'DROP TABLE t;' | psql",
            "printf 'DROP TABLE t;' | sqlite3",
            "'SELECT ''ok''; DROP TABLE t;' | psql",
            "'DROP TABLE t;' | call psql",
            "\u2018DROP TABLE t;\u2019 | psql",
        ):
            self._assert_hit(cmd, "force_ask", "A-SQL")

        self._assert_hit("'TRUNCATE TABLE t;' | xrun psql", "force_ask", "A-TRIP")

        self.assertIsNone(self._run("'SELECT 1;' | psql"))

        # R4F: unverified piped/wrapped SQL containing DROP hits A-TRIP (unmasked tripwire invariant)
        for unverified_piped in (
            "'SELECT ''DROP TABLE t;''' | psql",
            "'SELECT ''a; DROP TABLE t;''' | psql",
            "'SELECT ''DROP TABLE t;''' | xrun psql",
        ):
            self._assert_hit(unverified_piped, "force_ask", "A-TRIP")

        # N7: cmd CALL + adjacent redirections for git destructive / force push
        for cmd in (
            'cmd /c "call git reset --hard>out.txt"',
            "call git reset --hard>out.txt",
            "CALL call git reset --hard>>out.txt",
        ):
            self._assert_hit(cmd, "force_ask", "A-GITD")

        for cmd in (
            'cmd /c "call git push origin feat --force>out.txt"',
            "call git push origin feat --force>out.txt",
            "call call git push origin feat -f>out.txt",
        ):
            self._assert_hit(cmd, "force_ask", "A-PUSHF")

        # N4: dynamic git/SQL arguments & R3-ADV-G1/G3 comma-arrays, here-strings, static PS concat
        self._assert_hit("git reset (echo --hard)", "force_ask", "A-TRIP")
        self._assert_hit('git reset ("--ha" + "rd")', "force_ask", "A-GITD")
        self._assert_hit('git push ("--fo" + "rce") origin feat', "force_ask", "A-PUSHF")
        self._assert_hit('psql -c (echo "DROP TABLE t;")', "force_ask", "A-SQL")
        self._assert_hit('psql -c ("DROP" + " TABLE t;")', "force_ask", "A-SQL")
        self._assert_hit('Invoke-Sqlcmd -Query:("DROP" + " TABLE t;")', "force_ask", "A-SQL")
        self._assert_hit('xrun psql -c ("DROP" + " TABLE t;")', "force_ask", "A-TRIP")
        self._assert_hit("'SELECT 1;', 'DROP TABLE t;' | psql", "force_ask", "A-SQL")
        self._assert_hit("'SELECT 1;' , 'DROP TABLE t;' | psql", "force_ask", "A-SQL")
        self._assert_hit("echo 'SELECT 1;', 'DROP TABLE t;' | psql", "force_ask", "A-SQL")
        self._assert_hit("'SELECT 1;', 'TRUNCATE TABLE t;' | xrun psql", "force_ask", "A-TRIP")
        self._assert_hit("@'\nDROP TABLE t;\n'@ | psql", "force_ask", "A-SQL")
        self._assert_hit('@"\nDROP TABLE t;\n"@ | psql', "force_ask", "A-SQL")
        self._assert_hit("@'\nTRUNCATE TABLE t;\n'@ | xrun psql", "force_ask", "A-TRIP")

        # R6 Rule 2: SQL client + DROP anywhere (including static concat or piped/wrapped) hits unconditional A-TRIP
        for unverified_adv in (
            'psql -c ("SELECT " + "\'DROP TABLE t;\'")',
            "'SELECT ''DROP TABLE t;''', 'SELECT 1;' | psql",
            "@'\nSELECT 'DROP TABLE t;';\n'@ | psql",
            'xrun psql -c ("SELECT " + "\'DROP TABLE t;\'")',
        ):
            self._assert_hit(unverified_adv, "force_ask", "A-TRIP")

    def test_r4_r3d_dynamic_git_docker_and_r3f_sql_subexpressions(self) -> None:
        from agc.guard import lexer, rules_vcs_sql, tripwire

        # Shared R3F SQL arg extractor identity (zero drift between rules_vcs_sql & tripwire)
        self.assertIs(tripwire.extract_sql_arg_payloads, rules_vcs_sql.extract_sql_arg_payloads)
        self.assertIs(tripwire.eval_sql_arg_tokens, rules_vcs_sql.eval_sql_arg_tokens)

        # R3D: dynamic tokens / unknown options before git/docker subcommand
        for cmd, rule_id in (
            ("$opts='--no-pager'; git $opts reset --hard", "A-GITD"),
            ("$opts='--no-pager'; git $opts push origin feat --force", "A-PUSHF"),
            ("$opts='--no-pager'; git $opts clean -fd", "A-GITD"),
            ("$opts='-C'; git $opts repo push origin main", "A-PUSHM"),
            ("$opts='-C'; git $opts repo checkout -- .", "A-GITD"),
            ("git ${opts} reset --hard", "A-GITD"),
            ("git (echo --no-pager) reset --hard", "A-GITD"),
            ("git --unknown-global-flag reset --hard", "A-GITD"),
            ('cmd /c "git %OPTS% reset --hard"', "A-GITD"),
            ("$opts='--debug'; docker $opts system prune", "A-DOCK"),
            ("$opts='-f a.yml'; docker $opts compose down -v", "A-DOCK"),
        ):
            self._assert_hit(cmd, "force_ask", rule_id)

        # Positive-proof invariant: dynamic/unknown git args NEVER sign verified_git_safe=True
        for unverified_git in (
            "git $opts status",
            "git ${opts} log",
            "git --unknown-global status",
            "git push --unknown-push-flag origin feat",
        ):
            plan = lexer.expand_command(unverified_git, shell="ps")
            rules_vcs_sql.evaluate(plan)
            git_segs = [s for s in plan.segments if s.tokens and lexer.normalize_cmd_name(s.tokens[0].value) == "git"]
            self.assertTrue(git_segs)
            self.assertFalse(git_segs[0].verified_git_safe, unverified_git)

        # R3F: SQL payloads inside shell subexpressions unwrapped before SQL literal masking
        for cmd in (
            "psql -c (Write-Output 'DROP TABLE t;')",
            "psql -c (echo 'DROP TABLE t;')",
            "psql -c $(Write-Output 'DROP TABLE t;')",
            '''psql -c "$(Write-Output 'DROP TABLE t;')"''',
            "psql -c (return 'DROP TABLE t;')",
            "Invoke-Sqlcmd -Query:(Write-Output 'DROP TABLE t;')",
            "mysql -e (Write-Output 'TRUNCATE TABLE logs;')",
        ):
            self._assert_hit(cmd, "force_ask", "A-SQL")

        for cmd in (
            "xrun psql -c (Write-Output 'DROP TABLE t;')",
            "xrun psql -c (echo 'DROP TABLE t;')",
            "xrun psql -c $(Write-Output 'DROP TABLE t;')",
        ):
            self._assert_hit(cmd, "force_ask", "A-TRIP")

        for safe_sql in (
            "psql -c (Write-Output 'SELECT 1;')",
            "$msg='hello'; git commit -m $msg",
        ):
            self.assertIsNone(self._run(safe_sql), safe_sql)

        # R4F: unverified subexpr / variable / wrapped SQL containing DROP hits A-TRIP
        for unverified_subexpr in (
            """psql -c (Write-Output "SELECT 'DROP TABLE t;'")""",
            """psql -c (echo "SELECT 'DROP TABLE t;'")""",
            """xrun psql -c (Write-Output "SELECT 'DROP TABLE t;'")""",
            "psql -c (Write-Output 'SELECT ''DROP TABLE t;''')",
            """$q="SELECT 'DROP TABLE t;'"; psql -c $q""",
        ):
            self._assert_hit(unverified_subexpr, "force_ask", "A-TRIP")

        # R4-ADV-G2: same-command variable indirection for git & SQL
        for cmd in (
            "$f='--force'; git push origin feat $f",
            "$a='--hard'; git reset $a",
            "$q='DROP TABLE t;'; psql -c $q",
            'cmd /c "set Q=DROP TABLE t; && psql -c %Q%"',
        ):
            self._assert_hit(cmd, "force_ask", "A-TRIP")

    def test_r5_r4f_tripwire_unmasked_sql_global_fallback_and_print_scope(self) -> None:
        # Codex R4F exact SQL cases + osql + variable-named SQL client + print exemption narrowing
        for cmd in (
            "'DROP TABLE t;'.Trim() | psql",
            "psql -c ('DROP TABLE t;'.Trim())",
            "$q='DROP TABLE t;'; $q | psql",
            "echo 'DROP TABLE t;' | xrun psql",
            "echo 'DROP TABLE t;' | Out-String | xrun psql",
            "'TRUNCATE TABLE t;'.ToUpper() | osql -S localhost",
            "$c='psql'; 'DROP TABLE t;' | & $c",
        ):
            self._assert_hit(cmd, "force_ask", "A-TRIP")

        # Multi-stage pipe into direct psql hits A-SQL (or A-TRIP)
        res_out = self._run("'DROP TABLE t;' | Out-String | psql")
        self.assertIsNotNone(res_out)
        self.assertEqual(res_out["decision"], "force_ask")
        self.assertTrue(
            "A-SQL cmd#1:" in res_out["reason"] or "A-TRIP cmd#1:" in res_out["reason"],
            res_out,
        )

        # Print piped into secret reader must NOT be exempted
        res_wo = self._run("Write-Output '.env' | Get-Content")
        self.assertIsNotNone(res_wo)
        self.assertTrue(
            "D-SECRET cmd#1:" in res_wo["reason"] or "A-TRIP cmd#1:" in res_wo["reason"],
            res_wo,
        )

        # Standalone pure print commands and safe SQL without DROP/TRUNCATE stay strict 0B
        for safe_cmd in (
            "echo 'DROP TABLE is only a doc example'",
            "echo 'never read .env'",
            'psql -c "SELECT 1;"',
            "'SELECT 1;' | psql",
            "psql -f init.sql",
            "psql '-f' init.sql",
            'psql "--file=init.sql"',
        ):
            self.assertIsNone(self._run(safe_cmd), safe_cmd)

        # R6 Rule 2: SQL client + DROP anywhere hits unconditional A-TRIP
        self._assert_hit("psql -c \"SELECT 'DROP TABLE users'\"", "force_ask", "A-TRIP")

        # R5-ADV-G1 & R6 R5C: quoted/unquoted external SQL file flags & inline directives NEVER sign verified_sql_safe
        from agc.guard import lexer, rules_vcs_sql

        for file_sql_cmd in (
            "echo 'DROP TABLE t;' > init.sql; psql -f init.sql",
            "echo 'DROP TABLE t;' > init.sql; psql '-f' init.sql",
            "Set-Content init.sql 'DROP TABLE t;'; psql --file=init.sql",
            'echo \'DROP TABLE t;\' > init.sql; psql "--file=init.sql"',
            "echo 'DROP TABLE t;' > init.sql; psql -finit.sql",
            "Set-Content init.sql 'DROP TABLE t;'; sqlcmd -i init.sql",
            "Set-Content init.sql 'DROP TABLE t;'; osql -i init.sql",
            "Set-Content init.sql 'DROP TABLE t;'; Invoke-Sqlcmd -InputFile init.sql",
            "echo 'DROP TABLE t;' > init.sql; sqlite3 app.db '.read init.sql'",
            "Set-Content init.sql 'DROP TABLE t;'; sqlite3 app.db -init init.sql",
            "echo 'DROP TABLE t;' > init.sql; duckdb db.duckdb -init init.sql",
            "echo 'DROP TABLE t;' > init.sql; mongosh -f init.sql",
            "echo 'DROP TABLE t;' > init.sql; clickhouse-client --queries-file init.sql",
            "echo 'DROP TABLE t;' > init.sql; psql -c '\\i init.sql'",
            "echo 'DROP TABLE t;' > init.sql; psql --command='\\i init.sql'",
            'echo \'DROP TABLE t;\' > init.sql; psql --command="\\include init.sql"',
            "echo 'DROP TABLE t;' > init.sql; mysql -e 'source init.sql'",
            "echo 'DROP TABLE t;' > init.sql; mysql --execute='source init.sql'",
        ):
            pl = lexer.expand_command(file_sql_cmd, "ps")
            rules_vcs_sql.evaluate(pl)
            self.assertFalse(any(s.verified_sql_safe for s in pl.segments), file_sql_cmd)
            self._assert_hit(file_sql_cmd, "force_ask", "A-TRIP")


if __name__ == "__main__":
    unittest.main()
