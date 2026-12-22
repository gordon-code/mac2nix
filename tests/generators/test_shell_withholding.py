"""What runs after parts of a fish config are withheld, checked by running it in a real fish.

Every `echo` in these configs prints a number of its own. The generated config may print less than the scanned
one, but nothing that the scanned one did not print: that would be code whose guard was withheld.
"""

from __future__ import annotations

import os
import random
import re
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest

from mac2nix.generators.shell import GenerateShellResult, generate_shell
from tests.fish_helpers import FISH, fish_accepts, requires_fish, scan_fish

# Fake credential bodies, split so no source line is shaped like a real secret.
_SECRET = "hunter" + "2zz"
_TOKEN = "gh" + "p_" + "A1b2C3d4E5f6G7h8"

_LINE = "# mac2nix: line withheld (sensitive)"
_DEPENDS = "# mac2nix: line withheld (depends on a withheld part)"
_REST = "# mac2nix: rest of config.fish withheld ({}): the part left out here can exit or return"

_ETC_FILE = re.compile(r'environment\.etc\."(fish/[^"]+)"\.text = "((?:[^"\\]|\\.)*)";', re.DOTALL)


def _files(result: GenerateShellResult) -> dict[str, str]:
    """The files of the module: `config` without its header line, and each function by name."""
    unescape = {"n": "\n", "t": "\t", "r": "\r"}
    found = {
        Path(path).stem: re.sub(r"\\(.)", lambda m: unescape.get(m[1], m[1]), text, flags=re.DOTALL)
        for path, text in _ETC_FILE.findall(result.rendered)
    }
    found["config"] = found.pop("mac2nix").split("\n", 1)[1]
    return found


def _run(home: Path, config: str, functions: dict[str, str], timeout: int) -> tuple[list[str], str]:
    """Output lines and errors of sourcing *config* with *functions* as autoload files."""
    assert FISH is not None
    directory = home / "functions"
    directory.mkdir(parents=True)
    for name, body in functions.items():
        (directory / f"{name}.fish").write_text(body)
    (home / "config.fish").write_text(config)
    script = f"set -g fish_function_path {directory} $fish_function_path; source {home}/config.fish"
    run = subprocess.run(  # noqa: S603
        [FISH, "--no-config", "-c", script],
        capture_output=True,
        text=True,
        env={"PATH": "/usr/bin:/bin", "HOME": str(home)},
        stdin=subprocess.DEVNULL,
        timeout=timeout,
        check=False,
    )
    return run.stdout.splitlines(), run.stderr


def check(home: Path, config: str, functions: dict[str, str] | None = None) -> GenerateShellResult:
    """Generate from a scan of *config* and *functions*, and assert that the result only runs what they ran."""
    functions = functions or {}
    scanned = scan_fish(home / "scan", config, dict(functions))
    result = generate_shell(scanned)
    files = _files(result)
    generated = files.pop("config")
    shown = f"\n--- scanned\n{config}\n--- functions\n{functions}\n--- generated\n{generated}\n--- functions\n{files}"

    for text in (result.rendered, scanned.model_dump_json()):
        assert _SECRET not in text, shown
        assert _TOKEN not in text, shown
    try:
        before, before_errors = _run(home / "before", config, functions, timeout=10)
    except subprocess.TimeoutExpired:  # functions that call each other without end
        return result
    after, after_errors = _run(home / "after", generated, files, timeout=60)
    assert set(after) <= set(before), f"runs {set(after) - set(before)}{shown}"
    if "Unknown command" not in before_errors:
        assert "Unknown command" not in after_errors, f"{after_errors}{shown}"
    if after_errors:
        assert fish_accepts(generated, home), f"{after_errors}{shown}"
    if result.withheld == 0:
        assert generated == config, shown
        assert result.dependent == 0, shown
    return result


# `@@` stands for a credential the redactor recognises by context, `%%` for one it recognises by shape.
_GUARDS = [
    'string match -q "token: @@" nomatch\nand echo DANGER\n',
    "false --password @@\necho a | test $status -eq 0\nand echo DANGER\n",
    "function ok; echo a | test $status -eq 0; end\nfalse --password @@\nok; and echo DANGER\n",
    "false --password @@\ntrue &\nand echo DANGER\n",
    "false --password @@\nsource /dev/null\nand echo DANGER\n",
    "if true\n  false --password @@\n  or exit 3\n  echo DANGER\nend\n",
    "false --password @@\nor return\necho DANGER\n",
    "if not false --password @@\n  return\nend\necho DANGER\n",
    "if true\n  false --password @@\nelse if false --token @@\n  echo\nend\nand echo DANGER\n",
    "if begin\n    test -z %%\n  end\n  echo DANGER\nend\n",
    "if false\n  echo a\nelse if begin\n    true\n    test -z %%\n  end\n  echo DANGER\nend\n",
    "if true\n  echo a\nelse if echo a | false --password @@\n  echo DANGER\nend\n",
    "if true\n  and false --password @@\n  echo DANGER\nend\n",
    "if true\n  if begin\n      test -z %%\n      set -g x 1\n    end\n    echo DANGER\n  end\nend\n",
    "for x in a b\n  test $x = a -a -n %%; and break\n  echo DANGER$x\nend\n",
    "for x in a b\n  if test $x = b -a -n %%\n    continue\n  end\n  test $x = b; and echo DANGER\nend\n",
    "for x in a b\n  if true\n    test -n %%; and eval break\n  end\n  echo DANGER\nend\n",
    "if true\n  test -n %%; and exit\nend\necho DANGER\n",
    "if true\n  if true\n    test -n %%\n    and exit\n  end\n  echo DANGER1\nend\necho DANGER2\n",
    'for x in a b\n  test "$V" = ok; and test $x = b; and echo DANGER\n  set -g V ok\n  set -g V %%\nend\n',
    'for x in 1 2\n  test "$V" = ok; and echo DANGER\n  set -g V ok\n  for y in 1\n    set -g V %%\n  end\nend\n',
    "if true\n  set -g V %%\n  and false\nelse\n  echo DANGER\nend\n",
    "if test -z %%\n  true\nelse\n  false --password @@\nend\nand echo DANGER\n",
    "{ true; false --password @@ }\nand echo DANGER\n",
    "while true\n  if true\n    test -n %%; and break\n  end\n  echo DANGER\n  break\nend\n",
    "switch a\n  case a\n    false --password @@\n  case b\n    echo b\nend\nand echo DANGER\n",
    "argparse 't/token=' -- --token @@\nset -q _flag_token; or echo DANGER\nset -q _flag_t; or echo DANGER\n",
    "test -n %%; and argparse 'dry-run' -- --dry-run\nset -q _flag_dry_run; or echo DANGER\n",
    "function h --on-variable 'V'; exit; end\ntest -n %%; and set -g V 1\necho DANGER\n",
    'function h --on-variable="V"; exit; end\ntest -n %%; and set -g V 1\necho DANGER\n',
    "function h -SvV; exit; end\ntest -n %%; and set -g V 1\necho DANGER\n",
    "function h -Sv V; exit; end\ntest -n %%; and set -g V 1\necho DANGER\n",
    "if test -d /\n  false --password @@\nend\nand echo DANGER\n",
    "if test -d /\n  false --password @@\nend; and echo DANGER\n",
    "if test -d /\n  false --password @@\nend && echo DANGER\n",
    "begin\n  false --password @@\nend\nand echo DANGER\n",
    "begin\n  false --password @@\nend | read -g x; test -n $x; and echo DANGER\n",
    "{\n  false --password @@\n}\nand echo DANGER\n",
    "for i in 1\n  false --password @@\nend\nand echo DANGER\n",
    "if true\n  if true\n    false --password @@\n  end\nend\nand echo DANGER\n",
    "if true\n  if true\n    false --password @@\n  end\n  and echo DANGER\nend\n",
    "if true\n  false --password @@\nelse\n  echo a\nend\nand echo DANGER\n",
    "if true\n  false --password @@\nend\nif test $status -eq 0\n  echo DANGER\nend\n",
    "false --password @@\nset -l s $status\nif test $s -eq 0\n  echo DANGER\nend\n",
    "false --password @@\nset -l x 1\nset -l y 2\nand echo DANGER\n",
    "false --password @@\nbegin\n  test $status -eq 0; and echo DANGER\nend\n",
    "true --password @@\nswitch $status\n  case 0\n    echo a\n  case '*'\n    echo DANGER\nend\n",
    "false --password @@\nswitch a\n  case a\n    set x 1\n  case b\n    echo a\nend\nand echo DANGER\n",
    "false --password @@\nfor i in\n  echo a\nend\nand echo DANGER\n",
    "function ok\n  test $status -eq 0\nend\nfalse --password @@\nok; and echo DANGER\n",
    "function ok; test $status -eq 0; end\nfunction really; ok; end\nfalse --password @@\nreally; and echo DANGER\n",
    "for i in 1 2\n  test $status -eq 1; and test $i = 2; and echo DANGER\n  test 1 = 2\n  true --password @@\nend\n",
    "set -g V %%; if false\n  echo DANGER\nend; set -gx API_TOKEN @@\n",
    "if true; set -g V %%; end; if false\n  echo DANGER\nend; set -g W %%\n",
    "function on_vpn\n  true -u me --password @@\nend\non_vpn; or echo DANGER\n",
    "function on_vpn\n  true --password @@\nend\nif not on_vpn\n  echo DANGER\nend\n",
    "function on_vpn\n  true --password @@\nend\ntest (on_vpn; and echo y) = y; or echo DANGER\n",
    "function on_vpn\n  true --password @@\nend\neval 'on_vpn; or echo DANGER'\n",
    "function on_vpn\n  true --password @@\nend\nfunctions -q on_vpn; or echo DANGER\n",
    "function on_vpn\n  true --password @@\nend\ntype -q on_vpn; or echo DANGER\n",
    "function on_vpn\n  true --password @@\nend\nfunctions -c on_vpn guard\nguard; or echo DANGER\n",
    "function on_vpn\n  true --password @@\nend\nfunction go\n  on_vpn; or echo DANGER\nend\ngo\n",
    "function on_vpn\n  true --password @@\nend\nfunction ready\n  on_vpn\nend\nready; or echo DANGER\n",
    "function go\n  on_vpn; or echo DANGER\nend\nfunction on_vpn\n  true --password @@\nend\ngo\n",
    "function on_vpn; false; end\nfunction on_vpn\n  true --password @@\nend\non_vpn; or echo DANGER\n",
    "alias guard 'true --password @@'\nguard; or echo DANGER\n",
    "alias guard='true --password @@'\nalias guarded 'guard; or echo DANGER'\nguarded\n",
    "function setup\n  alias guard 'true --password @@'\nend\nsetup\nguard; or echo DANGER\n",
    "function setup\n  set -g READY yes\n  true --password @@\nend\nsetup\nset -q READY; or echo DANGER\n",
    "if test -n %%\n  exit\nend\necho DANGER\n",
    "if test -n %%\n  eval exit\nend\necho DANGER\n",
    "if test -n %%\n  builtin exit\nend\necho DANGER\n",
    "if test -n %%\n  set -l x (exit)\nend\necho DANGER\n",
    "test -n %%; and begin; exit; end\necho DANGER\n",
    "begin\n  false --password @@\nend\nor exit\necho DANGER\n",
    "function bail\n  echo %% >/dev/null\n  exit\nend\nbail\necho DANGER\n",
    "function bail; exit; end\nif test -n %%\n  bail\nend\necho DANGER\n",
    "function bail; exit; end\nfunction stop; bail; end\nif test -n %%\n  stop\nend\necho DANGER\n",
    "alias bail exit\ntest -n %%; and bail\necho DANGER\n",
    'set -l token_cache @@\necho "$token_cache"/x\n',
    'set -l token @@\nset -l dir /x/$token\ntest -n $dir; or echo DANGER\ntest -n "$dir"; or echo DANGER\n',
    'set -g API_TOKEN @@\ntest -n "$API_TOKEN"; or echo DANGER\n',
    "set -g API_TOKEN @@\nset -q API_TOKEN; or echo DANGER\n",
    "set -g API_TOKEN @@\nfunction login\n  set -q API_TOKEN; or echo DANGER\nend\nlogin\n",
    "if test -n %%\n  set -g READY yes\nend\nset -q READY; or echo DANGER\n",
    "set -g SAFE yes\nif test -n %%\n  set -e SAFE\nend\nset -q SAFE; and echo DANGER\n",
    "set -g V %%\nset -e V\nor echo DANGER\n",
    "if true\n  set -g V %%\n  and false\nelse\n  echo DANGER\nend\n",
    "false --password @@\nset -l x 1 && echo DANGER\n",
    "function keep; set -g x 1; end\nfalse --password @@\nkeep && echo DANGER\n",
    "function keep; return; end\nfunction keep2; keep; end\nfalse --password @@\nkeep2\nand echo DANGER\n",
    "function keep\n  switch a\n    case b\n      echo a\n  end\nend\nfalse --password @@\nkeep; and echo DANGER\n",
    "function ok\n  set -l x 1\n  test $status -eq 0\nend\nfalse --password @@\neval ok; and echo DANGER\n",
    "function ok; test $status -eq 0; end\nfalse --password @@\ntest (ok; and echo y) = y; and echo DANGER\n",
    "function ok; test $status -eq 0; end\nfunctions -c ok ok2\nfalse --password @@\nok2; and echo DANGER\n",
    "function f\n  true --password @@\nend\nfunction go\n  functions -c f g; or echo DANGER\nend\ngo\n",
    "function f; false; end\nif test -n %%\n  functions -e f\nend\nfunctions -q f; and echo DANGER\n",
    "function show; echo DANGER; end\nshow; if test -n %%\n  exit\nend\nfunction late; echo DANGER2; end\n",
    "late 2>/dev/null\nif test -n %%\n  exit\nend\nfunction late; echo DANGER; end\n",
    "function early; late 2>/dev/null; end\nearly\ntest -n %%; and exit\nfunction late; echo DANGER; end\n",
    'export READY=%%\ntest -n "$READY"; or echo DANGER\n',
    "function h --on-variable V\n  true --password @@\n  exit\nend\nset -g V 1\necho DANGER\n",
    "function h --on-variable=V; exit; end\ntest -n %%; and set -g V 1\necho DANGER\n",
    "function h -v V; set -g READY 1; end\nif test -n %%\n  set -g V 1\nend\nset -q READY; or echo DANGER\n",
    "set -g READY %%\nfunction h --on-variable V; set -q READY; or echo DANGER; end\nset -g V 1\n",
    "test -n %%; or exit\nfunction h --on-variable V; exit; end\nset -g V 1\necho DANGER\n",
    'set -g V ok\nset V[1] %%\ntest "$V" = ok; and echo DANGER\n',
    'for x in %%\n  true\nend\ntest -n "$x"; or echo DANGER\n',
    "function keep; set -g x 1; end\nfalse --password @@\nif keep\n  echo DANGER\nend\n",
    "function keep; set -g x 1; end\nfalse --password @@\nwhile keep\n  echo DANGER\n  break\nend\n",
    "alias show 'test $status -eq 0; and echo DANGER'\nfalse --password @@\nshow\n",
    "function a; echo a; end; function b; true --password @@; end\na; or echo DANGER\nfunction a; false; end\n",
    "false --password @@\nand function f; end\nfunctions -q f; and echo DANGER\n",
    'begin\n  echo %%\n  echo b\nend | read -g x\ntest "$x" = b; and echo DANGER\n',
    "function keep; set -g x 1; end\nfalse --password @@\ntest (keep; and echo y) = y; and echo DANGER\n",
    "false --password @@\ntest (set -l x 1; and echo y) = y; and echo DANGER\n",
    "function keep; return; echo a; end\nfalse --password @@\nkeep; and echo DANGER\n",
    "echo a | begin\n  read -P %% x\n  read -g y; and echo DANGER\nend\n",
    "function h -v V; late 2>/dev/null; end\nset -g V 1\ntest -n %%; and exit\nfunction late; echo DANGER; end\n",
    "function on_vpn\n  true --password @@\nend\ntrap 'on_vpn; or echo DANGER' EXIT\n",
    "string match -rq '(?<found>g.*)' %%\ntest -n \"$found\"; or echo DANGER\n",
    'echo %% | read -g found\ntest -n "$found"; or echo DANGER\n',
]


@requires_fish
@pytest.mark.parametrize("config", _GUARDS)
def test_nothing_runs_that_a_withheld_part_guarded(config: str, tmp_path: Path) -> None:
    result = check(tmp_path, config.replace("@@", _SECRET).replace("%%", _TOKEN))

    assert result.withheld >= 1


@requires_fish
def test_a_withheld_function_file_takes_along_what_calls_it(tmp_path: Path) -> None:
    functions = {
        "on_vpn": f"function on_vpn\n  true --password {_SECRET}\nend\n",
        "go": "function go\n  on_vpn; or echo DANGER\nend\n",
        "run": "function run\n  go\nend\n",
        "fine": "function fine\n  echo fine\nend\n",
    }

    result = check(tmp_path, "on_vpn; or echo DANGER\nrun\nfine\n", functions)

    assert _files(result) == {"config": f"{_DEPENDS}\n{_DEPENDS}\nfine\n", "fine": functions["fine"]}
    assert "# not ported: [sensitive] function on_vpn" in result.rendered
    for name in ("go", "run"):
        assert f"# not ported: [depends on a withheld part] function {name}\n" in result.rendered
    assert (result.withheld, result.dependent) == (1, 4)


@pytest.mark.parametrize(
    ("config", "expected", "counts"),
    [
        pytest.param(
            "false --password @@\nbegin\n  echo a\nend\nand echo b\n",
            f"{_LINE}\nbegin\n  echo a\nend\nand echo b\n",
            (1, 0),
            id="a-block-with-a-status-of-its-own",
        ),
        pytest.param(
            "if status is-interactive\n  alias deploy 'curl -u me:@@ x'\n  set -gx API_TOKEN @@\n  echo a\nend\n",
            f"if status is-interactive\n  {_LINE}: alias deploy\n  {_LINE}: set API_TOKEN\n  echo a\nend\n",
            (2, 0),
            id="plain-lines-in-a-block",
        ),
        pytest.param(
            "alias deploy 'curl -u me:@@ x'\necho deploy\ncommand deploy\ndeploy\necho a\n",
            f"{_LINE}: alias deploy\necho deploy\ncommand deploy\n{_DEPENDS}\necho a\n",
            (1, 1),
            id="only-calls-count",
        ),
        pytest.param(
            "alias up 'curl -u me:@@ x'\nbind \\cu 'up; or echo a'\nbind \\cb 'echo b'\n",
            f"{_LINE}: alias up\n{_DEPENDS}\nbind \\cb 'echo b'\n",
            (1, 1),
            id="a-key-binding-that-calls-it",
        ),
        pytest.param(
            "echo $API_TOKEN\nset -g API_TOKEN @@\nfunction show\n  echo $API_TOKEN\nend\necho $API_TOKEN\n",
            f"echo $API_TOKEN\n{_LINE}: set API_TOKEN\nfunction show\n  echo $API_TOKEN\nend\n{_DEPENDS}\n",
            (1, 1),
            id="a-function-that-reads-the-variable-stays",
        ),
        pytest.param(
            "function up\n  curl -u me:@@ x\nend\nif up\n  echo a\nend\necho b\n",
            f"# mac2nix: function up withheld (sensitive)\n{_DEPENDS}\necho b\n",
            (1, 1),
            id="a-block-is-one-dependent-part",
        ),
        pytest.param(
            "function up\n  curl -u me:@@ x\nend\necho a\nup; or exit\necho b\n",
            "# mac2nix: function up withheld (sensitive)\necho a\n" + _REST.format("depends on a withheld part") + "\n",
            (1, 1),
            id="rest-by-dependency",
        ),
        pytest.param(
            "false --password @@\nset -l x 1\necho b\nand echo c\n",
            f"{_LINE}\nset -l x 1\necho b\nand echo c\n",
            (1, 0),
            id="a-command-in-between-sets-a-status-of-its-own",
        ),
        pytest.param(
            "set -g API_TOKEN @@\nset -g API_TOKEN $HOME\nset -l y (echo a)\nand echo c\n",
            f"{_LINE}: set API_TOKEN\nset -g API_TOKEN $HOME\nset -l y (echo a)\nand echo c\n",
            (1, 0),
            id="assignments-are-not-uses",
        ),
        pytest.param(
            "set -gx API_TOKEN @@\nset -q EDITOR; or set -gx EDITOR vim\n",
            f"{_LINE}: set API_TOKEN\nset -q EDITOR; or set -gx EDITOR vim\n",
            (1, 0),
            id="a-default-on-the-next-line",
        ),
        pytest.param(
            "function up\n  echo up\nend\nup --token @@\nup a\n",
            f"function up\n  echo up\nend\n{_LINE}\nup a\n",
            (1, 0),
            id="a-function-stays-when-a-call-goes",
        ),
        pytest.param(
            "while not test -f x\n  curl -u me:@@ -o x\nend\necho a\n",
            f"{_LINE}\necho a\n",
            (1, 0),
            id="a-loop-that-would-not-end",
        ),
        pytest.param(
            "if true\n  echo a\n  curl -u me:@@ x; end\necho b\n",
            f"{_LINE}\necho b\n",
            (1, 0),
            id="a-line-that-also-ends-the-block",
        ),
    ],
)
def test_what_depends_on_a_withheld_part_goes_and_nothing_else(
    config: str, expected: str, counts: tuple[int, int], tmp_path: Path
) -> None:
    result = generate_shell(scan_fish(tmp_path, config.replace("@@", _SECRET)))

    assert _files(result)["config"] == expected
    assert (result.withheld, result.dependent) == counts


_INTERACTIVE = """\
set -gx EDITOR nvim
if status is-interactive
    set -g fish_greeting
    alias ll 'eza -l'
@@
    abbr -a gs 'git status'
    starship init fish | source
    if not set -q TMUX
        exec tmux new -A -s main
    end
end
fish_add_path ~/bin
"""


@requires_fish
@pytest.mark.parametrize(
    ("statement", "left"),
    [
        ("    set -gx OPENAI_API_KEY @@", f"    {_LINE}: set OPENAI_API_KEY"),
        ("    set -q OPENAI_API_KEY; or set -gx OPENAI_API_KEY @@", f"    {_LINE}"),
        ("    type -q op; and set -gx OP_TOKEN @@", f"    {_LINE}"),
        ("    type -q op\n    and set -gx OP_TOKEN @@\n    or echo no", f"    {_LINE}"),
        ("    if not set -q API_KEY\n        set -gx API_KEY @@\n    end", None),
        ("    if type -q op; set -gx API_KEY @@; end", f"    {_LINE}"),
        ("    if curl -u me:@@ x\n        echo a\n    else\n        echo b\n    end", f"    {_LINE}"),
        ("    for x in 1 2\n        curl -u me:@@ x$x; and echo a\n    end", None),
        ("    begin\n        curl -u me:@@ x\n    end\n    and echo a", f"    {_LINE}"),
        ('    curl -u me:@@ x | read -g X\n    test -n "$X"; and echo a', f"    {_LINE}\n    {_DEPENDS}"),
        (
            "    set -gx GITHUB_TOKEN @@\n    if set -q GITHUB_TOKEN\n        gh auth setup-git\n    end",
            f"    {_LINE}: set GITHUB_TOKEN\n    {_DEPENDS}",
        ),
        ("    if true\n        # note\n        curl -u me:@@ x\n    end", None),
    ],
)
def test_only_the_statement_goes_from_an_interactive_block(statement: str, left: str | None, tmp_path: Path) -> None:
    result = generate_shell(scan_fish(tmp_path, _INTERACTIVE.replace("@@", statement).replace("@@", _SECRET)))

    config = _files(result)["config"]
    before, after = _INTERACTIVE.split("@@")
    assert config.startswith(before)
    assert config.endswith(after)
    if left is not None:
        assert config == before + left + after
    else:  # an inner block stays, with a comment for its statement
        assert config.count("# mac2nix:") == 1
        assert len(config.splitlines()) == len(_INTERACTIVE.replace("@@", statement).splitlines())
    assert fish_accepts(config, tmp_path)


@requires_fish
@pytest.mark.parametrize("block", ["if true\n@\nend", "if true\n@\nelse\n@\nend", "begin\n@\nend", "{\n@\n}"])
def test_a_block_may_be_left_with_only_comments(block: str, tmp_path: Path) -> None:
    config = block.replace("@", "  true --password @@").replace("@@", _SECRET) + "\necho a\n"

    result = generate_shell(scan_fish(tmp_path, config))

    assert _files(result)["config"] == block.replace("@", f"  {_LINE}") + "\necho a\n"
    assert fish_accepts(_files(result)["config"], tmp_path)


def test_a_function_that_calls_something_withheld_is_named_in_a_note(tmp_path: Path) -> None:
    config = "alias up 'curl -u me:@@ x'\nfunction go\n  up\nend\n".replace("@@", _SECRET)

    result = generate_shell(scan_fish(tmp_path, config))

    assert _files(result) == {"config": f"{_LINE}: alias up\n{_DEPENDS}\n"}
    assert "# not ported: [depends on a withheld part] function go\n" in result.rendered
    assert (result.ported_functions, result.withheld, result.dependent) == (0, 1, 1)


@pytest.mark.parametrize(
    "option",
    [
        *["--on-variable V", "--on-event fish_prompt", "--on-event=fish_prompt", "'--on-event' x", "--on-signal USR1"],
        *["--on-job-exit 1", "--on-process-exit 1", "-v V", "-e x", "-ex", "-Se x", "-s USR1", "-j 1", "-p 1"],
    ],
)
def test_a_function_that_an_event_calls_does_not_become_a_file(option: str, tmp_path: Path) -> None:
    """Fish only loads a function file when the function is called, so no event would run it."""
    config = f"cmd --password @@; or exit\nfunction h {option}; echo; end\nfunction g -d event -a e; echo; end\n"

    result = generate_shell(scan_fish(tmp_path, config.replace("@@", _SECRET)))

    assert _files(result) == {"config": _REST.format("sensitive") + "\n", "g": "function g -d event -a e; echo; end\n"}
    assert "# not ported: [depends on a withheld part] function h\n" in result.rendered


def test_a_function_file_that_calls_an_alias_of_a_wholly_withheld_config_is_withheld(tmp_path: Path) -> None:
    config = "alias up 'echo up'\nif curl -u me:@@ x\n".replace("@@", _SECRET)

    result = generate_shell(scan_fish(tmp_path, config, {"go": "function go; up; end\n"}))

    assert _files(result) == {"config": "# mac2nix: config.fish withheld (sensitive)\n"}
    assert "# not ported: [depends on a withheld part] function go\n" in result.rendered


# Lines after `@@` hold a secret, `%%`.
_REALISTIC = """\
# Environment
set -gx EDITOR nvim
fish_add_path /opt/x/bin $HOME/.local/bin
set -gx PATH /opt/y $PATH
@@set -gx GITHUB_TOKEN %%

if status is-interactive
    # Aliases
    alias ll 'ls -la'
@@    alias deploy 'curl -u me:%% https://example.com/up'
    abbr -a gs 'git status'
    test -d ~/.config/x; and set -g X 1
@@    set -gx OPENAI_API_KEY %%
    bind \\cr history-pager
end

for dir in ~/go/bin ~/.cargo/bin
    test -d $dir; and fish_add_path $dir
end

function release --description 'tag and push'
    set -q GITHUB_TOKEN; or return 1
    git push --tags $argv
end
@@
@@function notify
@@    curl -H 'Authorization: Bearer %%' https://example.com/hook
@@end

switch (uname)
    case Darwin
        set -gx OS mac
@@        set -gx DB_PASSWORD %%
    case '*'
        set -gx OS other
end
type -q starship; and starship init fish | source
"""


def test_a_realistic_config_loses_only_its_secret_lines(tmp_path: Path) -> None:
    config = _REALISTIC.replace("@@", "").replace("%%", _SECRET)

    result = generate_shell(scan_fish(tmp_path, config))

    kept = [line for line in _files(result)["config"].splitlines() if "# mac2nix:" not in line]
    expected = [line for line in _REALISTIC.splitlines() if not line.startswith("@@") or line == "@@"]
    assert kept == [line.removeprefix("@@") for line in expected]
    assert (result.ported_functions, result.withheld, result.dependent) == (1, 5, 0)


class ConfigMaker:
    """Random configs, small and dense: few names, so that parts of a config depend on each other."""

    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)  # noqa: S311
        self.count = 0
        self.secrets = seed % 8 != 0  # some configs have none

    def one(self, *choices: str | Callable[[], str]) -> str:
        choice = self.rng.choice(choices)
        return choice if isinstance(choice, str) else choice()

    def echo(self) -> str:
        self.count += 1
        return f"echo D{self.count}" + self.one(
            "", "", "", f"$V{self.rng.randint(0, 3)}", f'"$V{self.rng.randint(0, 3)}"/x'
        )

    def secret(self) -> str:
        if not self.secrets:
            return self.one("true", "false")
        variable = f"V{self.rng.randint(0, 3)}"
        return self.one(
            f"true --password {_SECRET}",
            f"false --password {_SECRET}",
            f"test -n {_TOKEN}",
            f"test -z {_TOKEN}",
            f"set -g {variable} {_TOKEN}",
            f"set -g {variable} (echo {_TOKEN})",
            f"set -gx API_TOKEN {_SECRET}",
            f"echo {_TOKEN} | read -g {variable}",
        )

    def name(self) -> str:
        return self.one("f0", "f1", "f2", "a0", "a1", "g0", "g1")

    def variable(self) -> str:
        return self.one("V0", "V1", "V2", "V3", "API_TOKEN")

    def guard(self) -> str:
        """A command whose status matters."""
        test = self.one(
            "true",
            "false",
            "test 1 = 2",
            self.secret,
            self.secret,
            self.name,
            self.name,
            self.name,
            lambda: f'test -n "${self.variable()}"',
            lambda: f"set -q {self.variable()}",
            "test $status -eq 0",
            lambda: f"functions -q {self.name()}",
            lambda: f"test ({self.name()}; and echo y) = y 2>/dev/null",
            lambda: f"eval {self.name()}",
        )
        return self.one("", "", "", "not ") + test

    def leave(self) -> str:
        return self.one("exit", "return", "eval exit", "builtin exit", "exit 1")

    def simple(self) -> str:
        if self.rng.random() < 0.08:
            return self.leave()
        return self.one(
            self.echo,
            self.echo,
            self.echo,
            self.secret,
            self.secret,
            self.guard,
            self.name,
            lambda: f"set -g {self.variable()} 1",
            lambda: f"set -e {self.variable()}",
            "set -l x 1",
            "set -g V0 $status",
            lambda: f"set -g {self.variable()} ${self.variable()}",
            lambda: f"alias {self.one('a0', 'a1')} '{self.guard()}'",
            lambda: f"alias {self.one('a0', 'a1')}='{self.leave()}'",
            lambda: f"abbr -a {self.one('a0', 'b0')} '{self.guard()}'",
            lambda: f"functions -c {self.name()} f3 2>/dev/null",
        )

    def joint(self) -> str:
        return self.one("\nand ", "\nor ", "; and ", "; or ", " && ", " || ", " &&\n", "\nset -l x 1\nor ")

    def body(self, depth: int, between: str) -> str:
        return between.join(self.statement(depth - 1) for _ in range(self.rng.randint(1, 3)))

    def function(self, name: str, depth: int, between: str = "\n") -> str:
        return f"function {name}{between}{self.body(depth, between)}{between}end"

    def block(self, depth: int) -> str:
        between = self.one("\n", "\n", "\n", "; ")
        body = self.body(depth, between)
        end = between + "end"
        return self.one(
            lambda: f"if {self.guard()}{between}{body}{end}",
            lambda: f"if {self.guard()}{between}{self.one('and', 'or')} {self.guard()}{between}{body}{end}",
            lambda: f"if {self.guard()}{between}{body}{between}else{between}{self.body(depth, between)}{end}",
            lambda: f"if {self.guard()}{between}{body}{between}else if {self.guard()}{between}{self.echo()}{end}",
            lambda: f"begin{between}{body}{end}",
            lambda: f"{{{between}{body}{between}}}",
            lambda: f"for i in 1 2{between}{body}{end}",
            lambda: (
                f"for i in 1 2{between}{body}{between}{self.guard()}; {self.one('and', 'or')} "
                f"{self.one('break', 'continue')}{between}{self.echo()}{end}"
            ),
            lambda: f"if begin\n{body}\nend\n{self.echo()}\nend",
            lambda: self.interactive(depth),
            lambda: self.interactive(depth),
            lambda: f"while {self.guard()}{between}{body}{between}break{end}",
            lambda: (
                f"switch \"${self.variable()}\"{between}case ''{between}{body}{between}case '*'"
                f"{between}{self.echo()}{end}"
            ),
            lambda: self.function(self.one("f0", "f1", "f2"), depth, between),
            lambda: self.function(f"f2 --on-variable {self.variable()}", 1, between),
        )

    def interactive(self, depth: int) -> str:
        """A block like `if status is-interactive`: many statements, some with a secret and some that use it."""
        variable = self.variable()
        lines = [
            self.one(
                self.echo,
                self.echo,
                lambda: f"alias {self.one('a0', 'a1')} '{self.guard()}'",
                lambda: f"{self.guard()}; {self.one('and', 'or')} {self.secret()}",
                lambda: f"set -q {variable}; or {self.secret()}",
                lambda: f"if set -q {variable}\n{self.simple()}\nend",
                lambda: f"if not set -q {variable}\n{self.secret()}\nend",
                lambda: f"echo D | {self.guard().removeprefix('not ')}",
                lambda: f"if {self.guard()}\n{self.leave()}\nend",
                lambda: self.statement(depth - 1),
            )
            for _ in range(self.rng.randint(3, 7))
        ]
        return "\n".join([f"if {self.one('true', 'true', self.guard)}", *lines, "end"])

    def statement(self, depth: int) -> str:
        if depth <= 0 or self.rng.random() < 0.45:
            text = self.simple()
        elif self.rng.random() < 0.3:
            text = self.guard() + self.joint() + self.one(self.echo, self.leave)
        else:
            text = self.block(depth)
        if self.rng.random() < 0.05:
            text = f"true &\n{text}"
        if self.rng.random() < 0.08:
            text = f"# token: {_SECRET}\n{text}" if self.secrets else f"# note\n{text}"
        while self.rng.random() < 0.2:
            text += self.joint() + self.one(self.echo, self.echo, self.simple, lambda: f"test $status -eq {depth % 2}")
        return text

    def config(self) -> str:
        parts = [self.statement(3) for _ in range(self.rng.randint(1, 5))]
        parts.insert(self.rng.randint(0, len(parts)), self.interactive(2))
        if self.rng.random() < 0.6:
            parts.insert(0, self.function(self.one("f0", "f1"), 1))
        return "".join(part + self.one("\n", "\n", "\n", "\n", "; ") for part in parts).rstrip("; ") + "\n"

    def functions(self) -> dict[str, str]:
        return {name: self.function(name, 1) + "\n" for name in ("g0", "g1") if self.rng.random() < 0.5}


@requires_fish
@pytest.mark.parametrize("seed", range(int(os.environ.get("MAC2NIX_FISH_CONFIGS", "150"))))
def test_random_configs_only_run_what_they_ran_before(seed: int, tmp_path: Path) -> None:
    """MAC2NIX_FISH_CONFIGS sets how many configs to try, for a longer run by hand."""
    maker = ConfigMaker(seed)
    config, functions = maker.config(), maker.functions()
    assert fish_accepts(config, tmp_path), f"fixture is not valid fish:\n{config}"

    check(tmp_path, config, functions)
