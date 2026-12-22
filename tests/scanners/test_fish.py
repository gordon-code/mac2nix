"""Tests for the fish source tokenizer: block tracking, secret redaction and sensitive-name rules."""

from __future__ import annotations

import random
import time
from pathlib import Path

import pytest

from mac2nix.scanners import _fish
from mac2nix.scanners._fish import (
    block_depth,
    command_words,
    function_blocks,
    function_header,
    redact_fish_source,
    source_pipelines,
    tokenize,
)
from mac2nix.scanners._utils import REDACTED, SENSITIVE_VALUE_PREFIX_RE, holds_secret
from tests.fish_helpers import CONTEXTS, FISH, LEAKS, TIME_LIMIT, TOKEN_SHAPES, fill, fish_accepts, requires_fish

# Fake credential body, split so no source line is shaped like a real secret.
_SECRET = "hunter" + "2zz"
_USERPASS = "me:" + _SECRET

# --- block tracking ---

_AFTER = "\nset -gx AFTER yes\nfunction g\n echo g\nend"
_G_SOURCE = "function g\n echo g\nend"

# Commands that contain block keywords in non-keyword positions, nest blocks, or open them mid-line.
_BODIES = [
    "echo hi",
    "if true; echo; end",
    "if true\n echo\nend",
    "echo end",
    "echo 'end'",
    'echo "end"',
    "echo \\\n end",
    "set x end",
    "while true; break; end",
    "begin; echo; end",
    "begin\n echo\nend | cat",
    "{ echo hi; }",
    "if not true; end",
    "if true; and if false; end; end",
    "true; and begin; echo; end",
    "true && begin; echo; end",
    "true || begin; end",
    "! begin; end",
    "switch x; case y; echo; end",
    "switch x\ncase if\necho\nend",
    "function inner; end",
    "function inner\nend",
    "for i in if for; end",
    "echo (if true; echo; end)",
    'echo "$(if true; echo; end)"',
    "echo a#b end",
    "echo 'a\nend\nb'",
    'echo "a\nend\nb"',
    "echo \\# ; if true; end",
    "FOO=bar begin; end",
    "if true;end",
    "if true\nelse if false\nend",
    "if true; else; if false; end; end",
    "command if",
    "time begin; end",
    "begin -h",
    "if --help",
    "echo $end",
    "echo {if,end}",
    "if true # c'c\nend",
    "echo a\\\n#b\nif true; end",
    "string match -r '(if)' x",
    "if test (count $x) -gt 0; end",
    "if begin; true; end\n echo\n end",
    "cat x | while read line; echo $line; end",
    "echo a | begin; read b; end",
]
_FORMS = [
    pytest.param("function f\n{b}\nend", id="multiline"),
    pytest.param("function f; {b}; end", id="one-line"),
    pytest.param("function f -d 'x'\n{b}\nend # tail", id="with-options-and-comment"),
]


# A comment runs to the end of its line, so these only work with the body on lines of its own.
_COMMENT_BODIES = ["# end", "echo hi # end", "echo hi;# if"]


def _named(text: str) -> list[tuple[str, str]]:
    return [(block.name, text[block.start : block.end]) for block in function_blocks(text)[0]]


@pytest.mark.parametrize(
    ("form", "body"),
    [
        *[pytest.param(form.values[0], body, id=f"{form.id}-{body}") for form in _FORMS for body in _BODIES],
        *[pytest.param(_FORMS[0].values[0], body, id=f"multiline-{body}") for body in _COMMENT_BODIES],
    ],
)
def test_blocks_end_where_fish_ends_them(form: str, body: str, tmp_path: Path) -> None:
    source = form.format(b=body)
    text = source + _AFTER

    blocks, unclosed = function_blocks(text)

    assert unclosed == []
    assert _named(text) == [("f", source.removesuffix(" # tail")), ("g", _G_SOURCE)]
    assert not any(block.conditional for block in blocks)
    if FISH:
        assert fish_accepts(text, tmp_path), "fixture is not valid fish"


@pytest.mark.parametrize(
    ("text", "names"),
    [
        pytest.param("function f\n echo hi\n", ["f"], id="no-end"),
        pytest.param("function f\n if true\n echo\nend\n", ["f"], id="inner-block-closed-outer-not"),
        pytest.param("function f\n echo 'x\nend\n", ["f"], id="end-inside-open-quote"),
        pytest.param('function f\n echo "x\nend\n', ["f"], id="end-inside-open-double-quote"),
        pytest.param("function f\n echo (foo\nend\n", ["f"], id="end-inside-open-substitution"),
        pytest.param("function f; end\nfunction g\n echo\n", ["g"], id="second-unclosed"),
    ],
)
def test_function_without_end_is_reported_by_name_only(text: str, names: list[str]) -> None:
    blocks, unclosed = function_blocks(text)

    assert unclosed == names
    assert all(block.name not in names for block in blocks)


def test_several_functions_on_one_line() -> None:
    text = "function a; echo 1; end; function b; echo 2; end\n"

    assert function_blocks(text)[1] == []
    assert _named(text) == [
        ("a", "function a; echo 1; end"),
        ("b", "function b; echo 2; end"),
    ]


def test_functions_inside_an_if_block_are_captured() -> None:
    text = "if status is-interactive\n  function f\n    echo hi\n  end\nend\nfunction g\nend\n"

    assert function_blocks(text)[1] == []
    assert _named(text) == [
        ("f", "function f\n    echo hi\n  end"),
        ("g", "function g\nend"),
    ]


def test_function_defined_inside_another_has_no_entry_of_its_own() -> None:
    text = "function outer\n  function inner\n    echo\n  end\nend\n"

    assert [block.name for block in function_blocks(text)[0]] == ["outer"]


@pytest.mark.parametrize(
    ("text", "conditional"),
    [
        ("function f; end", False),
        ("echo a\nfunction f; end", False),
        ("if true; end; function f; end", False),
        ("if true\nfunction f; end\nend", True),
        ("begin\nfunction f; end\nend", True),
        ("true; and function f; end", True),
        ("true; or function f; end", True),
        ("true && function f; end", True),
        ("true ||\nfunction f; end", True),
    ],
)
def test_a_definition_that_something_decides_about_is_conditional(text: str, conditional: bool) -> None:
    assert [block.conditional for block in function_blocks(text)[0]] == [conditional]


@pytest.mark.parametrize(
    ("text", "depth"),
    [
        ("echo hi", 0),
        ("if true", 1),
        ("if true; end", 0),
        ("function f\n begin\n", 2),
        ("end", -1),
        ("echo end", 0),
        ("echo 'if'", 0),
        ("if true; else if false", 1),
        ("{ echo", 1),
    ],
)
def test_block_depth(text: str, depth: int) -> None:
    assert block_depth(text) == depth


@pytest.mark.parametrize(
    ("header", "name"),
    [
        ("f", "f"),
        ("f -d 'x' -a a b", "f"),
        ("--description 'on event' --argument-names e f", "f"),
        ("-S f", "f"),
        ("-- f", "f"),
        ("--on-event fish_prompt f", "f"),
        ("--on-event=fish_prompt f", "f"),
        ("-e fish_prompt f", "f"),
        ("-efish_prompt f", "f"),
        ("--on-variable PWD f", "f"),
        ("-dep f", "f"),
        ("-Sd text f", "f"),
        ("-h", None),
    ],
)
def test_function_header(header: str, name: str | None) -> None:
    assert function_header(header.replace("on event", "on-event").split()) == name


# --- redaction ---

_SURVIVORS = [
    "set -l token (gh auth token)",
    "tmux new-session",
    "tmux new-session -s foo",
    "tmux new-session -d -s main; tmux attach",
    "ssh -p 22 h",
    "ssh -i ~/.ssh/id_ed25519 host",
    "docker run -u 1000:1000 i",
    "docker run --user 1000:1000 i",
    'curl -H "Authorization: Bearer $token" x',
    'curl -H "Authorization: Bearer $TOKEN" https://x/y',
    "alias disk-usage 'du -sh *'",
    "alias task-foo 'task foo'",
    "alias tn 'tmux new-session -s'",
    "alias pw pwd",
    "set -gx SSH_AUTH_SOCK ~/.1password/agent.sock",
    "set -e API_TOKEN",
    "set -q API_TOKEN",
    "set -gx KEYTIMEOUT 1",
    "git log --author=foo",
    "git commit --author 'Me <me@example.com>'",
    "set -l author $argv[1]",
    "set -l keyboard us",
    "set -l path $PATH",
    "set token $argv[1]",
    'set token "$argv[1]"',
    "read -P 'name: ' name",
    "read --prompt 'password: ' x",
    "read -s -P 'Password: ' password",
    'test -n "$token"; and echo ok',
    "for key in (seq 3); echo $key; end",
    "set -l key $argv[1]; echo hi",
    "set -l keys",
    "set -l pattern abc",
    "set -l tokens $tokens $x",
    "curl -u $USER:$TOKEN x",
    "curl -u me:$TOKEN x",
    'curl -s -u "me@example.com:$TOKEN" x',
    'curl --user me:"$A$B[1]" x',
    "alias jira 'curl -u me:$TOKEN x'",
    'set -gx CURL_OPTS "--user me:$TOKEN"',
    "wget --user=me:$TOKEN x",
    'curl -u "$USER:$TOKEN" x',
    "TOKEN=$x cmd",
    "TOKEN=(gh auth token) cmd",
    "cmd --token $x",
    "cmd --token (gh auth token)",
    "kubectl get secret foo",
    "gh auth login",
    "curl -sSL https://example.com/y -o z",
    "git clone git@github.com:a/b",
    "mount_smbfs //me@nas/share /x",
    "mount_smbfs //$SMB_USER:$SMB_PASS@nas/share /x",
    "rsync a //nas/share:/x@y",
    "echo robot12345: ok",
    "curl 'https://h/?sig=$SIG&page=2'",
    "git commit --signature sig=yes",
    "set -gx CHROOT12345 x",
    "rsync -e 'ssh -p 22' a h:/b",
    "mysql -P 3306 -u root",
    "set -l token (op read op://vault/item/field)",
    "set -gx API_TOKEN (cat ~/.token)",
    "set -gx GPG_TTY (tty)",
    "complete -c foo -l token -d 'the token'",
    "complete -c gh -l author",
    "echo 'Session: started'",
    "echo 'Private: yes'",
    "set -gx V (string split : $x)[1]",
    "set -gx API_TOKEN (string split : $x)[1]",
    'set -gx V "it\'s"',
    "echo \"it's\" 'ok'",
    "git config user.name Me",
    "aws configure set region us-east-1",
    "read -P 'name: ' name < /dev/null",
    "set -g fish_key_bindings fish_vi_key_bindings",
    "set -g fish_color_keyword blue --bold",
    "set -gx FZF_TMUX_KEY t",
    "set -gx FZF_CTRL_T_KEY ctrl-t",
    "set -gx MY_TMUX_KEY C-a",
    "set -gx MONKEY banana",
    "set -gx COMPASS north",
    "set -gx SUDO_BYPASS yes",
    "set -gx PASSTHROUGH 1",
    "set -gx PASSIVE_MODE on",
    "sudo -u bob ls",
    "set -l session $argv[1]",
    "set session main",
    "set -l session (tmux display-message -p '#S')",
    "set -l session (basename $PWD | tr . _)",
    "set -l pat '*.log'",
    'set -l pat "*$argv[1]*"',
    "set -gx XDG_SESSION_TYPE x11",
    "set -gx SESSION_FILE ~/state/session-2024-01-01-a.json",
    "for session in work home; echo $session; end",
    "echo main | read -l session",
    "echo 'private: yes'",
    "tmux new --session main",
    "set -g fish_prompt_pwd_dir_length 3",
    "set -g fish_prompt_pwd_full_dirs 2",
    "set -g tide_pwd_icon_home X",
    "PWD=/tmp cmd",
    "env PWD=/tmp cmd",
    "alias pwd='pwd -P'",
    'echo "pwd=$PWD"',
    "echo 'pwd: /tmp'",
    "docker run -e PWD=/app -it x",
    "docker run -e PWD=app -it x",
    "apptainer exec --pwd=/work img",
    """set -l short_pwd (string replace -r "^$HOME" '~' $PWD)""",
    "set -g theme_show_pwd yes",
    "set -l last_pwd ''",
    "set -l file_pat '*.log'",
    "vault login -method oidc role=dev",
    "vault login -no-print -address https://vault.example.com -method=github",
    "alias vl2 'vault login -address https://vault.example.com -method=github'",
    'echo "Not logged in, run vault login first"',
    'echo "ngrok config add-authtoken <token>"',
    "set -gx API_TOKEN (cat ~/.env | grep GITHUB_TOKEN | cut -d= -f2)",
    "set -gx API_TOKEN (cat ~/.env | grep '^GITHUB_TOKEN=' | cut -d= -f2)",
    "vault login",
    "vault login $VAULT",
    "vault login -method=userpass username=me",
    "ngrok http 80",
    "networksetup -setairportpower en0 off",
    "networksetup -setairportnetwork en0 Wifi",
    "set -gx API_TOKEN (pass show github/token | head -n1)",
    'set -gx API_TOKEN (op read "op://Private/x/y" | string trim)',
    "set -gx API_TOKEN (security find-generic-password -s x -w 2>/dev/null | tr -d '\\n')",
    'set -gx API_TOKEN "$(pass show x | head -n1)"',
    "set -gx API_TOKEN (string trim < ~/.token)",
    "set -gx API_TOKEN (string trim <~/.token)",
    "set -gx API_TOKEN (base64 -d < ~/.token | string trim)",
    "set -gx API_TOKEN (grep ^x= ~/.env | cut -d= -f2)",
    """string match -rq '^(?<proto>https?)://(?:(?<user>[^:@]+)(?::(?<pass>[^@]+))?@)?(?<host>[^/:]+)' -- $argv[1]""",
    "docker run -p 80:80 i",
    "docker run -p 80:80 -u 1000:1000 i",
    "podman run -p 80:80 i",
    "docker login -u me --password-stdin",
    "redis-cli -h db -p 6380 ping",
    "htpasswd ~/.htpasswd me",
    "htpasswd -c -C 10 ~/.htpasswd me",
    "setenv PATH /usr/bin",
    "sudo -u bob docker run -u 1000:1000 i",
    'set -gx DOCKER_OPTS "--user 1000:1000"',
    "set -gx https_proxy http://proxy.corp:8080",
    "curl -x proxy.corp:8080 h",
    "curl -u $U:$P h",
    "curl -o out -d @body.json h",
    "curl -b cookies.txt h",
    "mysql -p mydb",
    "mysql -uroot -h db",
    "tmux setenv -g DISPLAY :0",
    "launchctl setenv PATH /usr/bin",
    "npm config set prefix ~/.npm",
    "git -C /x config user.name Me",
    "abbr -a gco git checkout",
    "abbr -a --position anywhere L '| less'",
    "abbr -a gs gh secret list",
    "curl 'https://h/?token=$T&page=2'",
    'curl "https://h/?token=$T&page=2" -o x',
    'curl -H "Authorization: Bearer $(gh auth token)" h',
    "curl -H 'X-Api-Key: '(cat ~/.key) h",
    "curl -d '{\"token\":\"'$T'\"}' h",
    "alias c 'curl -H \"Authorization: Bearer $token\" h'",
    "set -gx API_TOKEN (cat (dirname $f)/token)",
    "set -gx API_TOKEN (fetch --default $x)",
    "echo 'press any key'",
    "echo 'Password: '",
    "# don't forget: it's fine",
]


@pytest.mark.parametrize("template", LEAKS)
def test_redaction_removes_the_secret(template: str) -> None:
    source = template.replace("@@", _SECRET)

    redacted = redact_fish_source(source)

    assert _SECRET not in redacted
    assert redact_fish_source(redacted) == redacted


@pytest.mark.parametrize(
    "template",
    ["git clone https://@@@github.com/x", "curl 'https://@@@host/x'", "echo ssh://@@@h", "set -gx U https://@@@h"],
)
def test_a_long_userinfo_without_a_password_is_redacted(template: str) -> None:
    userinfo = "fake" * 6

    assert userinfo not in redact_fish_source(template.replace("@@", userinfo))


@pytest.mark.parametrize(
    "source", ["git clone https://me@github.com/x", "echo https://$SOME_LONG_VARIABLE_NAME_HERE@h"]
)
def test_a_short_or_variable_userinfo_survives(source: str) -> None:
    assert redact_fish_source(source) == source


@pytest.mark.parametrize("shape", sorted(TOKEN_SHAPES))
@pytest.mark.parametrize("context", CONTEXTS)
def test_known_credential_shapes_are_redacted_wherever_they_appear(shape: str, context: str) -> None:
    token = TOKEN_SHAPES[shape]
    assert SENSITIVE_VALUE_PREFIX_RE.search(token), "fixture is not a recognised credential shape"

    redacted = redact_fish_source(context.format(t=token))

    assert token not in redacted
    assert REDACTED in redacted


@pytest.mark.parametrize("source", _SURVIVORS)
def test_ordinary_commands_survive_redaction(source: str) -> None:
    assert redact_fish_source(source) == source


def test_redaction_keeps_the_rest_of_a_line() -> None:
    source = f"alias deploy 'curl -u {_USERPASS} https://example.com/up' # keep me"

    assert redact_fish_source(source) == f"alias deploy 'curl -u {REDACTED} https://example.com/up' # keep me"


_KEY_BEGIN = "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
_KEY_END = "-----END " + "OPENSSH PRIVATE KEY-----"


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        pytest.param(
            f'set -gx K "{_KEY_BEGIN}\n@@\n{_KEY_END}"\necho b\n', f'set -gx K "{REDACTED}"\necho b\n', id="quoted"
        ),
        pytest.param(f"# {_KEY_BEGIN}\n# @@\n# {_KEY_END}\necho b\n", f"# {REDACTED}\necho b\n", id="commented"),
        pytest.param(f"echo a\n# {_KEY_BEGIN}\n# @@\n# cut off\n", f"echo a\n# {REDACTED}", id="no-last-line"),
    ],
)
def test_a_private_key_goes_from_its_first_line_to_its_last(source: str, expected: str) -> None:
    assert redact_fish_source(source.replace("@@", _SECRET)) == expected


def test_text_that_does_not_settle_is_withheld_whole(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_fish, "_MAX_PASSES", 1)

    assert redact_fish_source(f"echo ok\nset -gx API_TOKEN {_SECRET}\n") == REDACTED
    assert redact_fish_source("echo ok\n") == "echo ok\n"


def test_a_value_that_starts_inside_quotes_keeps_the_closing_quote() -> None:
    source = f'echo token"={_SECRET}"\necho b\n'

    assert redact_fish_source(source) == f'echo token"={REDACTED}"\necho b\n'


@pytest.mark.parametrize(
    ("text", "pipelines"),
    [
        ("a | source", ["a | source"]),
        ("a | b |\n source\necho c", ["a | b |\n source"]),
        ("a | source | b | source; c | .", ["a | source | b | source", "c | ."]),
        ("a | source | b", ["a | source"]),
        ("source x; a | b; or source y", []),
    ],
)
def test_source_pipelines(text: str, pipelines: list[str]) -> None:
    assert source_pipelines(text) == pipelines


def test_a_group_that_never_closes_does_not_hide_one_that_does() -> None:
    commands, _comments = tokenize("echo {a {b c} d\necho e", 0, 22)

    assert [command_words("echo {a {b c} d\necho e", command) for command in commands] == [
        ["echo", "{a", "{b c}", "d"],
        ["echo", "e"],
    ]


# 16 characters or more with a digit, built from pieces.
_OPAQUE = "A1b2C3d4" + "E5f6G7h8I9"


@pytest.mark.parametrize(
    "template",
    [
        "set -gx MY_SESSION @@",
        "set -gx MY_COOKIE '@@'",
        "set -l private x @@",
        "MY_SESSION=@@ cmd",
        "cmd --session @@",
        "cmd --session=@@",
        "curl 'https://h/?session=@@&a=b'",
        "echo 'session: @@'",
        "for session in @@; end",
        "echo @@ | read -l session",
        "set -l session (echo @@)",
        "setenv MY_SESSION @@",
        "abbr -a session @@",
        "alias vl 'vault login @@'",
    ],
)
def test_words_with_an_everyday_meaning_need_a_value_that_looks_like_a_token(template: str) -> None:
    ordinary = template.replace("@@", "main")

    assert _OPAQUE not in redact_fish_source(template.replace("@@", _OPAQUE))
    if "(echo" not in template:
        assert redact_fish_source(ordinary) == ordinary


@pytest.mark.parametrize("name", ["MY_SESSION", "X_PRIVATE", "X_COOKIE", "XDG_SESSION_TYPE", "pat", "sessions"])
def test_names_with_an_everyday_meaning_depend_on_the_value(name: str) -> None:
    assert holds_secret(name, _OPAQUE)
    assert holds_secret(name, f'"{_OPAQUE}"')
    for value in (
        "x11",
        "main",
        "a-long-value-without-digits",
        f"/tmp/{_OPAQUE}/x",
        f"${_OPAQUE}",
        "a b c 1 2 3 4 5 6",
    ):
        assert not holds_secret(name, value)


@pytest.mark.parametrize("name", ["db_pwd", "my_pat", "ghpat"])
def test_lower_case_names_that_may_be_local_need_a_value_of_some_length_with_a_digit(name: str) -> None:
    assert holds_secret(name, "abcdefg1")
    assert not holds_secret(name, "abcdef1")
    assert not holds_secret(name, "*.abcdefgh")
    assert holds_secret(name.upper(), "x")


def test_a_byte_order_mark_does_not_hide_the_first_command() -> None:
    assert redact_fish_source(f"\ufeffset -gx API_TOKEN {_SECRET}\n") == f"set -gx API_TOKEN {REDACTED}\n"


def test_redaction_normalises_line_endings() -> None:
    redacted = redact_fish_source("echo a\r\necho b\rset -gx API_TOKEN x\n")

    assert redacted == f"echo a\necho b\nset -gx API_TOKEN {REDACTED}\n"


def test_redaction_is_idempotent_on_arbitrary_fragments() -> None:
    parts = ["set ", "-gx ", "API_TOKEN ", "token", "=", "'", '"', "(", ")", "\\", "\n", "#", " ", "read ", "| "]
    parts += ["alias ", "x", "$v", "curl ", "-u ", "a:b", "--", ";", "echo ", ":", "[", "]", "https://", "@h", "{"]
    parts += ["}", "***"]
    rng = random.Random(3)  # noqa: S311
    for _ in range(3000):
        source = "".join(rng.choice(parts) for _ in range(rng.randint(1, 25)))
        once = redact_fish_source(source)
        assert redact_fish_source(once) == once, repr(source)


@pytest.mark.parametrize(
    "source",
    [
        pytest.param(fill("("), id="open-parens"),
        pytest.param(fill(" -x", "set"), id="flags"),
        pytest.param(fill("\"'"), id="quotes"),
        pytest.param(fill("(a ", "set token "), id="nested-substitutions"),
        pytest.param(fill("token="), id="assignments"),
        pytest.param(fill("echo a | read key | "), id="read-pipelines"),
        pytest.param(fill("echo a | read key | echo b |\n"), id="read-pipelines-by-line"),
        pytest.param(fill('"token":'), id="json-keys"),
        pytest.param(fill("eyJ"), id="jwt-prefixes"),
        pytest.param(fill("://a:"), id="userinfo-prefixes"),
        pytest.param(fill("bearer "), id="bearers"),
        pytest.param(fill("\\\n"), id="continuations"),
        pytest.param(fill("set -l x (a)\n"), id="many-lines"),
        pytest.param(fill("set token 'a\n"), id="unclosed-quotes"),
        pytest.param(fill("curl -u a:b;"), id="many-curl"),
        pytest.param(fill('"$('), id="open-substitutions"),
        pytest.param(fill("token=a "), id="assignments-on-one-line"),
        pytest.param(fill("token=$a "), id="variable-assignments-on-one-line"),
        pytest.param(fill("token=$a ", "# "), id="variable-assignments-in-a-comment"),
        pytest.param(fill("token=(a) "), id="substitution-assignments"),
        pytest.param(fill("it's (a 'b) \"", "# "), id="unbalanced-prose"),
        pytest.param(fill("# ", "# "), id="hashes"),
        pytest.param(fill("(", "# "), id="open-parens-in-a-comment"),
        pytest.param(fill("curl -u $a "), id="curl-in-one-command"),
        pytest.param(fill("git config token $a "), id="setters-in-one-command"),
        pytest.param(fill("set -x a ", "'", "'"), id="quoted-sets"),
        pytest.param('echo "$(echo ' * 20 + "x" + ')"' * 20, id="closed-nested-substitutions"),
        pytest.param(fill("echo {a,b\n"), id="open-braces"),
        pytest.param(fill("{a}{"), id="open-and-closed-braces"),
        pytest.param(fill("session="), id="weak-assignments"),
        pytest.param(fill("session=abc "), id="weak-assignments-on-one-line"),
        pytest.param(fill("a", "set session "), id="one-long-weak-value"),
        pytest.param(fill("vault login a "), id="positional-in-one-command"),
        pytest.param(fill("git config "), id="setters-without-a-name"),
        pytest.param(fill("PWD=a ", "echo '", "'"), id="directory-assignments"),
        pytest.param(fill("echo a | read session | "), id="weak-read-pipelines"),
        pytest.param(fill("echo {a,b ", "# "), id="open-braces-in-a-comment"),
    ],
)
def test_redaction_time_is_bounded_on_pathological_input(source: str) -> None:
    start = time.monotonic()
    redact_fish_source(source)
    assert time.monotonic() - start < TIME_LIMIT


def test_source_pipelines_time_is_bounded_on_one_long_pipeline() -> None:
    start = time.monotonic()
    assert len(source_pipelines(fill(" | source", "x"))) == 1
    assert time.monotonic() - start < TIME_LIMIT


@requires_fish
@pytest.mark.parametrize(
    "source",
    [
        "function f\n  if set -l key (foo); echo hi; end\nend",
        "function f\n  cat x | while read -l key value\n    echo $key\n  end\nend",
        "function f; set -gx API_TOKEN abc; end",
        "function f\n echo $x | begin; read key; end\nend",
        'function f\n  test -n "$x"; or begin; set -g key 1; return; end\nend',
        "function f\n for i in 1 2; echo $i | read -l key\n echo $key\n end\nend",
        "function f\n if set -q x; set -l key 1; else\n echo\n end\nend",
        "function f\n set -l token foo; or return 1\nend",
        'function f\n set -l x "$(cmd --password foo)"\nend',
        "function f\n echo x | read key; and begin\n echo\n end\nend",
        "function f\n set -l token (security find-generic-password -s x -w); or return 1\nend",
    ],
)
def test_redacted_function_bodies_still_parse(source: str, tmp_path: Path) -> None:
    assert fish_accepts(source, tmp_path), "fixture is not valid fish"

    assert fish_accepts(redact_fish_source(source), tmp_path)


# --- sensitive names ---


@pytest.mark.parametrize(
    "name",
    [
        "TOKEN",
        "APIKEY",
        "GITHUBTOKEN",
        "AUTHKEY",
        "API_TOKEN",
        "api-key",
        "apiKey",
        "secret",
        "password",
        "PGPASSWORD",
        "passwd",
        "AWS_SECRET_ACCESS_KEY",
        "NPM_CONFIG_AUTH",
        "AUTHORIZATION",
        "GH_AUTHTOKEN",
        "DB_PASS",
        "DBPASS",
        "DB_PW",
        "DB_PWD",
        "MYSQL_PWD",
        "SESSION_TOKEN",
        "session_key",
        "PRIVATE_KEY",
        "GITHUB_PAT",
        "MY_PAT",
        "GHPAT",
        "dbPwd",
        "PGPWD",
        "PW",
        "PASS",
        "PASSCODE",
        "MY_CREDS",
        "API_KEYS",
        "API_KEY2",
        "API_KEY_PROD",
        "FZF_API_KEY",
        "TMUX_AUTH_TOKEN",
        "PASSWORD_BYPASS",
    ],
)
def test_names_that_suggest_a_secret_are_sensitive(name: str) -> None:
    assert holds_secret(name, "x")


@pytest.mark.parametrize(
    "name",
    [
        "EDITOR",
        "PATH",
        "HOME",
        "PWD",
        "OLDPWD",
        "path",
        "compat",
        "PAGER",
        "ll",
        "tn",
        "disk-usage",
        "task-foo",
        "GIT_AUTHOR_NAME",
        "author",
        "authors",
        "KEYBOARD",
        "KEYTIMEOUT",
        "SSH_AUTH_SOCK",
        "OLD_PWD",
        "fish_prompt_pwd_dir_length",
        "fish_prompt_pwd_full_dirs",
        "tide_pwd_icon_home",
        "compatible",
        "fish_key_bindings",
        "fish_color_keyword",
        "FZF_TMUX_KEY",
        "FZF_CTRL_R_KEY",
        "FZF_KEY_OPTS",
        "MY_TMUX_KEY",
        "MONKEY",
        "COMPASS",
        "BYPASS",
        "PASSTHROUGH",
        "PASSIVE",
    ],
)
def test_ordinary_names_are_not_sensitive(name: str) -> None:
    assert not holds_secret(name, _OPAQUE)
