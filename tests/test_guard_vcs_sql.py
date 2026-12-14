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

        for safe_cmd in (
            "git push origin -- --force",
            "psql -c 'SELECT /* DROP TABLE tmp */ 1'",
            "psql -c 'SELECT 1 -- DROP TABLE tmp'",
        ):
            self.assertIsNone(self._run(safe_cmd), safe_cmd)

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

        for safe_cmd in (
            'psql -c "SELECT \'DROP TABLE users\'"',
            'psql -c "SELECT \'it\'\'s not DROP TABLE users\'"',
            'mysql -e "SELECT \'DROP TABLE users\'"',
            'sqlite3 db.sqlite "SELECT \'DROP TABLE users\'"',
            'echo "SELECT \'DROP TABLE users\'" | psql -d app',
            'git commit -m "fix \u2013 formatting"',
        ):
            self.assertIsNone(self._run(safe_cmd), safe_cmd)


if __name__ == "__main__":
    unittest.main()
