"""Boundary cases for evidence validation; no command strings are executed."""
from copy import deepcopy
from types import SimpleNamespace
import pytest
from aegisx_api.detection.rules import command_line as rules


@pytest.mark.parametrize("path,expected", [
    (None,False),(1,False),("",False),("/",False),("relative",False),("//bin/sh",False),
    ("/bin/../sh",False),("/bin/./sh",False),("/bin/",False),("/bin/\x00sh",False),
    ("/bin/sh",True),("/"+"a"*4095,True),("/"+"a"*4096,False),
])
def test_evidence_path_boundaries(path, expected):
    """Absolute, canonical, bounded, control-free paths only: EP and BVA 4096/4097."""
    assert rules._safe_path(path) is expected


@pytest.mark.parametrize("script,expected", [
    ("",[]),("  \t\r",[]),("#comment",[]),("#comment\necho ok",[("\n",True),("echo",False),("ok",False)]),
    ("echo 'a;b'",[("echo",False),("a;b",False)]),
    ('echo "a\\b"',[("echo",False),("ab",False)]),
    ("echo a\\ b",[("echo",False),("a b",False)]),
    ("echo '",None),('echo "a\\',None),("echo a\\",None),
    ("echo 2>file",[("echo",False),("2>",True),("file",False)]),
    ("echo 2 >file",[("echo",False),("2",False),(">",True),("file",False)]),
])
def test_tokenizer_preserves_literal_operator_boundary(script, expected):
    """Quoted/escaped operators stay literal; malformed quoting is rejected without execution."""
    assert rules._shell_tokens(script) == expected


@pytest.mark.parametrize("field,value", [
    ("pid",True),("pid",0),("pid",2**31),("ppid",-1),("ppid",False),("uid",True),("uid",-1),("uid",2**32),
    ("started_at",None),("started_at","not-a-date"),("command_line_complete",False),
    ("command_line",None),("command_line",[]),("command_line",[1]),("command_line",["sh","\x00"]),
    ("command_line",[""]),("command_line",["sh"]*257),("command_line",["sh","a"*4097]),
    ("command_line",["other"]),("command_line",["/bin/../sh"]),("executable","/bin//sh"),
])
def test_malformed_process_evidence_never_becomes_authoritative(field, value):
    """Raw PID/UID/argv identity constraints reject malformed, coercible and excessive evidence."""
    data = {"pid":1,"ppid":0,"uid":1000,"started_at":"2026-12-15T00:00:00Z", "name":"sh",
            "executable":"/bin/sh","user":"student","command_line":["sh"],"command_line_complete":True}
    data[field] = deepcopy(value)
    assert rules._evidence(SimpleNamespace(event_type="process.command_line_observed",source="process_snapshot",data=data)) is None


@pytest.mark.parametrize("argv,expected", [
    (("sh",),None),(("sh","-c"),None),(("sh","--help","-c","hello"),None),
    (("sh","-x"),None),(("sh","-x","-c","hello"),"hello"),
])
def test_code_argument_requires_supported_prefix_and_value(argv, expected):
    """Unknown flags or missing code arguments do not infer script execution."""
    assert rules._code_argument(rules._Command("sh",argv),"-c",frozenset({"-x"})) == expected
