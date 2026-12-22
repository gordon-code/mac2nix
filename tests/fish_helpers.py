"""Helpers shared by the tests of the fish tokenizer, the shell scanner and the shell generator."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from mac2nix.models.services import ShellConfig
from mac2nix.scanners.shell import ShellScanner

FISH = shutil.which("fish")
# CI installs fish for these tests; there they fail without it, so that they cannot go missing unnoticed.
requires_fish = pytest.mark.skipif(
    FISH is None and "GITHUB_ACTIONS" not in os.environ, reason="fish not on PATH (required in CI)"
)


def fish_accepts(source: str, home: Path) -> bool:
    """Whether fish parses *source* (no execution, no user config)."""
    assert FISH is not None
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(home)}
    result = subprocess.run(  # noqa: S603
        [FISH, "--no-config", "--no-execute", "-c", source],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    return result.returncode == 0 and not result.stderr


def patch_login_shell(shell_path: str):
    """Patch _get_login_shell to return a specific shell path."""
    return patch.object(ShellScanner, "_get_login_shell", return_value=shell_path)


def scan_fish(
    home: Path,
    config: str | bytes | None = None,
    functions: dict[str, str | bytes] | None = None,
    *,
    conf_d: dict[str, str] | None = None,
) -> ShellConfig:
    """Scan a throwaway fish home; the real user's config is never read."""
    fish_dir = home / ".config" / "fish"
    (fish_dir / "functions").mkdir(parents=True)
    if config is not None:
        (fish_dir / "config.fish").write_bytes(config if isinstance(config, bytes) else config.encode())
    for name, source in (functions or {}).items():
        (fish_dir / "functions" / f"{name}.fish").write_bytes(source if isinstance(source, bytes) else source.encode())
    if conf_d:
        (fish_dir / "conf.d").mkdir()
        for name, source in conf_d.items():
            (fish_dir / "conf.d" / name).write_text(source)
    scratch_env = {"HOME": str(home), "XDG_CONFIG_HOME": str(home / ".config")}
    with (
        patch_login_shell("/opt/homebrew/bin/fish"),
        patch("mac2nix.scanners.shell.Path.home", return_value=home),
        patch.dict(os.environ, scratch_env),
    ):
        result = ShellScanner().scan()
    assert isinstance(result, ShellConfig)
    return result


# `@@` stands for the secret.
LEAKS = [
    "set -gx API_TOKEN @@",
    "set -Ux API_TOKEN '@@'",
    "set -l token @@",
    'set --global --export api_key "@@"',
    "set -gx API_TOKEN (echo @@)",
    "set -gx API_TOKEN (command echo @@)",
    "set -gx API_TOKEN (cat x | grep @@)",
    "set -gx API_TOKEN (env FOO=@@ cmd)",
    "set -gx API_TOKEN (builtin printf @@)",
    "set -gx API_TOKEN (/bin/echo @@)",
    "set -gx API_TOKEN ('echo' @@)",
    "set -gx API_TOKEN (\\echo @@)",
    "set -gx API_TOKEN (base64 -d @@)",
    "set -gx API_TOKEN (begin; echo @@; end)",
    "set -gx API_TOKEN $foo @@",
    "set -gx API_TOKEN \\\n  @@",
    "set \\\n -gx API_TOKEN @@",
    "set -gx API_TOKEN 'line1\n@@'",
    'set -gx "API_TOKEN" @@',
    "alias foo 'curl -H \"Authorization: Bearer @@\"'",
    'alias foo="API_KEY=@@ cmd"',
    "alias foo 'mysql -p@@'",
    "API_KEY=@@ cmd",
    "env API_KEY=@@ cmd",
    "cmd --token @@",
    "cmd --token=@@",
    "cmd --password '@@'",
    "cmd --api-key \\\n@@",
    "curl -u me:@@ http://x",
    "curl --user me:@@ http://x",
    "curl -sSu me:@@ http://x",
    "curl -u 'me:@@' http://x",
    'curl -u "me:@@" http://x',
    "curl http://x -u me:@@",
    "curl -ume:@@ http://x",
    "git clone https://me:@@@github.com/x",
    "git clone 'https://me:@@@github.com/x'",
    'echo \'{"password": "@@"}\'',
    'echo {\\"password\\": \\"@@\\"}',
    'curl -d "{\\"password\\": \\"@@\\"}" http://x',
    "curl -d 'user=a&password=@@' http://x",
    "curl 'http://x/?access_token=@@'",
    "curl 'http://x/?a=1&token=@@&b=2'",
    "curl -H 'X-Api-Key: @@' x",
    'curl -H "X-Api-Key: @@" x',
    "curl -H X-Api-Key:@@ x",
    "curl -H 'Authorization: Basic @@' x",
    "curl -H 'Cookie: sid=@@' x",
    "echo @@ | read -gx API_TOKEN",
    "echo @@ | read token",
    "echo @@ | read -l -P foo token",
    "echo @@ |\n read token",
    "echo @@ | \\\n read token",
    "# set -gx API_TOKEN @@",
    "#API_TOKEN=@@",
    "# password: @@",
    "set -gx PGPASSWORD @@",
    "set -gx MYSQL_PWD @@",
    "set -gx DBPASS @@",
    "set -gx GITHUB_PAT @@",
    "set -gx API_TOKEN[1] @@",
    "set -a tokens @@",
    "set -p api_keys @@",
    "set -gx -- API_TOKEN @@",
    "set -g --path API_TOKEN @@",
    "string join '' @@ | read -l password",
    "set -gx API_TOKEN (string join '' @@)",
    "abbr -a foo 'API_TOKEN=@@ cmd'",
    "abbr --add foo --token @@",
    "function f; set -gx API_TOKEN @@; end",
    "if true; set -x API_TOKEN @@; end",
    "test $x = y; and set -x API_TOKEN @@",
    "begin set -x API_TOKEN @@; end",
    "for token in @@; end",
    "for password in @@ b; echo; end",
    "function f -a token; echo; end",
    "argparse token= -- --token @@",
    "set -gxS API_TOKEN @@",
    "set -gx API_TOKEN 'a -e b' @@",
    "set -gx API_TOKEN -- @@",
    "set -Sx token @@",
    "wget --password=@@ x",
    "wget --http-password @@ x",
    "sshpass -p @@ ssh h",
    "sshpass -p'@@' ssh h",
    "mysql -u root -p@@",
    "/usr/bin/curl -u me:@@ x",
    "command curl -u me:@@ x",
    "(curl -u me:@@ x)",
    "set x (curl -u me:@@ x)",
    "set x (curl -d @(foo | bar) -u me:@@ x)",
    "curl 'http://x;y' -u me:@@",
    "curl 'http://x?a&b' -u me:@@",
    'curl -X POST "http://x?a=1&b=2" -u me:@@',
    "psql postgres://u:@@@h/db",
    "set -gx REDIS_URL redis://:@@@h:6379",
    "set -gx DATABASE_URL postgres://u:@@@h/db",
    "export API_TOKEN=@@",
    "export 'API_TOKEN=@@'",
    "set -gx API_TOKEN=(echo @@)",
    "tee f <<< token=@@",
    "set --export API_TOKEN @@",
    "set -gx {API_TOKEN} @@",
    "set -gx A B; set -gx API_TOKEN @@",
    "set -Uxq token; or set -Ux token @@",
    "set -q token; or set token @@",
    'set -gx API_TOKEN "(cat @@)"',
    "openssl enc -pass pass:@@",
    'echo "token: @@"',
    "echo 'token: \"@@\"'",
    "http POST x password=@@",
    "http POST x password:=@@",
    "aws configure set aws_secret_access_key @@",
    "aws configure set aws_session_token @@ --profile p",
    "git config github.token @@",
    "git config --global --add user.password @@",
    "read token < (echo @@ | psub)",
    "read -l token < (printf %s @@ | psub)",
    "curl -H 'Set-Cookie: sid=@@' x",
    "echo a | read key | echo b | read -l token",
    # quoted parts inside a word
    "alias foo='curl -u me:@@ h'",
    "alias foo='mytool --password @@'",
    "alias foo='set -gx API_TOKEN @@'",
    "alias foo='mysql -uroot -p@@ db'",
    "alias foo='sshpass -p @@ ssh h'",
    "alias foo='echo (curl -u me:@@ h)'",
    'alias foo "mytool --password \\"a @@\\" x"',
    "echo {'set -gx API_TOKEN @@'}",
    "echo {(curl -u me:@@ h)}",
    "fish -c \"fish -c 'set -gx API_TOKEN @@; pwd'\"",
    # parens in quoted text
    'abbr -a foo "curl -u me:@@ h/(date +%F)"',
    "fish -c 'set -gx API_TOKEN @@; foo (pwd)'",
    "alias foo 'echo :(; curl -u me:@@ h'",
    # text where quotes do not pair up
    "# don't run curl -u me:@@ h",
    "# don't run curl -u me:@@ h, it's old",
    '# e.g. "curl -u me:@@ h',
    "# example: set -gx API_TOKEN @@",
    "# note # set -gx API_TOKEN @@",
    "#     # set -gx API_TOKEN @@",
    # a tool behind a wrapper
    "sudo -E curl -u me:@@ h",
    "sudo -u bob curl -u me:@@ h",
    "env -i curl -u me:@@ h",
    "nohup curl -u me:@@ h &",
    "xargs curl -u me:@@",
    "time -p sshpass -p @@ ssh h",
    "ssh h mysqldump -p@@ db",
    "wget --user=me:@@ h",
    "curl -o mysql -u me:@@ h",
    # NAME VALUE pairs
    "launchctl setenv API_TOKEN @@",
    "sudo launchctl setenv API_TOKEN @@",
    "tmux setenv API_TOKEN @@",
    "tmux setenv -g API_TOKEN @@",
    "tmux set-environment -t work API_TOKEN @@",
    "abbr -a mypassword @@",
    "abbr -a --position anywhere mytoken @@",
    "npm config set //npm.corp/:_authToken @@",
    "npm config set //npm.corp/:_authToken=@@",
    """curl -d '{"user":"a","pwd":"@@"}' x""",
    """echo '{"pwd": "@@"}'""",
    'set -gx ODBC "DRIVER={x}; SERVER=db; UID=sa; PWD=@@"',
    'sqlcmd "UID=sa PWD=@@"',
    'sqlcmd "PWD=@@ User ID=sa"',
    "# db pwd: @@",
    "echo 'pwd: @@'",
    "vault login -method token @@",
    "set -gx API_TOKEN (cat ~/x | xargs -I@ echo @@)",
    "set -gx API_TOKEN (sudo -u me echo @@)",
    "vault login @@",
    "vault login -no-print @@",
    "ngrok authtoken @@",
    "ngrok config add-authtoken @@",
    "networksetup -setairportnetwork en0 'My Wifi' @@",
    "sudo networksetup -setairportnetwork en0 Wifi '@@'",
    'set -gx ODBC "Server=db;Uid=sa;Pwd=@@;"',
    'set -gx ODBC "Server=db;UID=sa;PWD=@@;"',
    'set -gx PG "host=db user=sa pwd=@@"',
    "curl 'https://x/api?user=a&pwd=@@'",
    "curl -d pwd=@@ x",
    "set -g db_pwd @@",
    "set -gx GHPAT @@",
    "set -gx MY_PAT @@",
    "set -gx MY_PAT[1] @@",
    "alias [API_TOKEN @@",
    "set -l session_token @@",
    "set -gx API_TOKEN (echo @@ | base64)",
    "set -gx API_TOKEN (cat x | string replace y @@)",
    "set -gx API_TOKEN (cat x; or echo @@)",
    "set -gx API_TOKEN (sudo echo @@)",
    "set -gx API_TOKEN (string trim @@ < x)",
    "setenv API_TOKEN @@",
    "if true; setenv API_TOKEN '@@'; end",
    "# password: (@@)",
    'echo token"=@@"',
    "docker login -u me -p @@ registry.example.com",
    "docker login -p@@ -u me",
    "sudo docker --config ~/.d login -up me -p '@@'",
    "alias dl 'podman login -p @@ quay.io'",
    "redis-cli -a @@ ping",
    "redis-cli -h db -p 6380 -a '@@'",
    "htpasswd -b ~/.htpasswd me @@",
    "htpasswd -cb -B -C 10 ~/.htpasswd me @@",
    "htpasswd -nb me @@ > x",
    "npm --global config set _authToken @@",
    "npm set _authToken @@",
    "git -C /x config github.token @@",
    "git config --file ~/.x --add github.token @@",
    "aws --profile p configure set aws_secret_access_key @@",
    "aws configure set aws_secret_access_key --profile p @@",
    # more ways to pass credentials
    "curl -sSfume:@@ h",
    "curl -Lu me:@@ h",
    'curl "-ume:@@" h',
    "curl -u'me:@@' h",
    "curl -u 'me:$@@' h",
    "curl -u me:\\$@@ h",
    "curl '-ume:$@@' h",
    "alias c 'curl -u me:\\$@@ h'",
    "alias c \"curl -u 'me:$@@' h\"",
    "curl -u me:$A:@@ h",
    'curl -u "me:$A-@@" h',
    "curl -U me:@@ h",
    "curl --proxy-user me:@@ h",
    "curl --proxy me:@@@h h",
    "curl -x me:@@@h:80 h",
    "curl -b 'sid=@@' h",
    "curl --cookie sid=@@ h",
    "set -gx https_proxy me:@@@h:80",
    "https_proxy=me:@@@h:80 cmd",
    'set -gx ALL_PROXY "me:@@@h"',
    'set -gx CURL_OPTS "--user me:@@"',
    'set -gx CURL_OPTS "-u me:@@"',
    "set -gx CURL_OPTS -s -u me:@@",
    "set -gx PW @@",
    "set -gx MY_JWT @@",
    "set -gx DB_PSWD @@",
    "set -l db_pswd @@",
    "mount_smbfs //me:@@@nas/share /x",
    "mount_smbfs '//DOMAIN;me:@@@nas/share' /x",
    "mount_smbfs //DOMAIN\\;me:@@@nas/share /x",
    "set -gx SHARE //me:@@@nas/share",
    "alias share 'mount -t smbfs //me:@@@nas/share /x'",
    "curl 'https://x.blob.core.windows.net/c/b?sv=2024-01-01&sr=b&sig=@@%2Fx%3D&se=2030'",
    "curl https://x.blob.core.windows.net/c?sig=@@",
    "set -gx PASS @@",
    "set -gx PASSCODE @@",
    "set -gx MY_CREDS @@",
    # substitutions that print a literal
    'set -gx API_TOKEN (bash -c "echo @@")',
    "set -gx API_TOKEN (command sh -c 'echo @@')",
    "set -gx API_TOKEN (python3 -c 'print(\"@@\")')",
    "set -gx API_TOKEN (/usr/bin/python3.12 -c 'print(\"@@\")')",
    "set -gx API_TOKEN (fetch --default @@)",
    'set -gx API_TOKEN (fetch --default "@@")',
    "set -gx API_TOKEN (fetch --default=@@)",
    "set -gx API_TOKEN (cat (echo @@ | psub))",
    'set -gx API_TOKEN "$(echo @@)"',
    # text values run to the end of what encloses them
    'set -gx X "password: it\'s@@"',
    'set -gx X "password=ab;@@"',
    'set -gx X "password=ab,@@"',
    "set -gx X 'token: ab\"@@\"'",
    "set -gx X 'token:\n  @@'",
    'set -gx X "token=\\"ab cd @@\\""',
    "# password: it's@@",
    "# token = ab;@@",
    "# token: ab # @@",
    "echo 'token='\"$x\"'@@'",
    'echo "token: ab"@@',
    "fish_add_path /x/token=@@",
    'echo "Authorization: Basic $U @@"',
    # blocks and continuations
    "{ set -gx API_TOKEN @@; }",
    "{; set -gx API_TOKEN @@; }",
    "{# note\nset -gx API_TOKEN @@; }",
    "set -gx API_TOKEN \\\n  # the token\n  @@",
    "echo " + "(" * 30 + "curl -u me:@@ h" + ")" * 30,
]

# Credential shapes that are recognised without any key name, built from pieces.
TOKEN_SHAPES = {
    "github-oauth": "gh" + "p_" + "A1b2C3d4E5f6",
    "github-fine-grained": "github" + "_pat_" + "A1b2C3d4E5f6",
    "stripe-live": "sk" + "_live_" + "A1b2C3d4E5f6",
    "openai": "s" + "k-" + "proj" + "A1b2C3d4E5f6G7h8I9",
    "aws-access": "AK" + "IA" + "ABCDEFGH" + "23456712",
    "slack-bot": "xo" + "xb-" + "1234567890-abcdefgh",
    "slack-webhook": "hooks.slack.com/" + "services/" + "T000/B000/abcdefgh",
    "jwt": "ey" + "Jabcd" + ".ey" + "Jefgh" + ".sigpart",
    "gitlab": "gl" + "pat-" + "A1b2C3d4E5f6G7h8I9",
    "npm": "npm" + "_" + "A1b2C3d4E5f6G7h8I9j0K1",
    "google": "AI" + "za" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6",
    "huggingface": "hf" + "_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5",
    "digitalocean": "dop" + "_v1_" + "a1b2c3d4e5" * 4,
    "vault": "hv" + "s." + "A1b2C3d4E5f6G7h8I9j0K1",
    "discord-webhook": "discord" + ".com/api/" + "webhooks/" + "123456/A1b2C3d4E5f6",
    "discordapp-webhook": "discordapp" + ".com/api/v10/" + "webhooks/" + "123456/A1b2C3d4E5f6",
    "telegram-bot": "bo" + "t123456789:" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r",
    "webhook-secret": "wh" + "sec_" + "A1b2C3d4E5f6G7h8",
    "age": "AGE-SECRET" + "-KEY-" + "A1B2C3D4E5F6G7H8I9J0",
    "sendgrid": "S" + "G." + "A1b2C3d4E5f6G7h8" + "." + "I9j0K1l2M3n4O5p6",
    "bearer": "Bear" + "er " + "abcdefgh1234",
    "pem": "-----BEGIN " + "RSA PRIVATE KEY" + "-----",
    "pgp": "-----BEGIN " + "PGP PRIVATE KEY BLOCK" + "-----",
}
CONTEXTS = [
    "echo {t}",
    "set -gx FOO {t}",
    "alias foo 'cmd {t}'",
    "# note {t}",
    "curl -H 'X-Thing: {t}' https://example.com",
]

# Work that grows with the square of the input takes far longer than this on `fill` sized text; work that
# grows with the input takes a second or two, also on a busy machine.
TIME_LIMIT = 20


def fill(unit: str, before: str = "", after: str = "") -> str:
    """*unit* repeated to twice the size of the largest config the scanner reads."""
    return before + unit * (512 * 1024 // len(unit)) + after
