"""Static recognizer tests: all command/code values are inert data, never run."""
import pytest
from aegisx_api.detection.rules import command_line as rules

@pytest.mark.parametrize('family,args,expected',[
 ('curl',['--url'],False),('curl',['--url','file:///fixture'],False),('curl',['-H'],False),
 ('curl',['--url','https://example.invalid/fixture'],True),
 ('curl',['--header','fixture: value','https://example.invalid/fixture'],True),
 ('wget',['-O'],False),('wget',['-O','fixture','https://example.invalid/fixture'],False),
 ('wget',['--output-document=-','https://example.invalid/fixture'],True),
 ('wget',['--output-document=fixture','https://example.invalid/fixture'],False),
 ('wget',['-qO-','https://example.invalid/fixture'],True),
 ('wget',['--quiet','-O','-','https://example.invalid/fixture'],True),
 ('curl',['--unknown','https://example.invalid/fixture'],False),
])
def test_download_recognizer_requires_known_options_and_stdout(family,args,expected):assert rules._download_stdout(family,args) is expected

@pytest.mark.parametrize('args',[['>'],['256>','fixture'],['<&','fixture'],['3>&','fixture'],['unsupported']])
def test_incomplete_or_unsupported_stdio_is_not_a_socket_match(args):assert not rules._socket_stdio(args)

@pytest.mark.parametrize('args',[['>'],['2>&','5'],['1>','fixture'],['1>&','6','0<&','5']])
def test_fd_binding_requires_complete_stdin_and_stdout(args):assert not rules._stdio_bound_to_fd(args,{5})

@pytest.mark.parametrize('code',[
 'import socket; socket.attribute()',
 'from socket import socket as make; x = make(); x = 1',
 'import socket; value.attribute = socket.socket()',
 'import socket; s=socket.socket(); s.connect(("",0))',
 'import socket; s=socket.socket(); s.connect(("example.invalid",70000))',
 'import socket; s=socket.socket(); s.connect(("example.invalid",443)); s.fileno(1)',
 'import socket; s=socket.socket(); s.connect(("example.invalid",443)); for_invalid = [1]',
 'import os;\nfor i in range(3):\n print(i)',
 'import os;\nfor i in range(3):\n os.dup2(0,i)',
 'import subprocess; subprocess.run([1])',
 'import subprocess; subprocess.run(unknown)',
 'import os; os.system("unterminated \'")',
])
def test_partial_python_evidence_does_not_infer_connected_shell(code):
 assert not rules._python_socket(rules._Command('python',('python','-c',code)))

@pytest.mark.parametrize('family,argv',[
 ('python',('python','-c','(')),('python',('python','-c')),('perl',('perl','-e','print "fixture"')),
 ('php',('php','-r','echo "fixture";')),('ruby',('ruby','-e','puts "fixture"')),
 ('perl',('perl','-e','STR0')),('php',('php','-r','"unterminated')),
])
def test_other_language_recognizer_needs_linked_socket_and_shell_evidence(family,argv):
 assert not (rules._python_socket(rules._Command(family,argv)) if family=='python' else rules._language_socket(rules._Command(family,argv)))

@pytest.mark.parametrize('family,argv',[
 ('chmod',('chmod','--')),('chmod',('chmod','0755','/tmp/fixture')),('chmod',('chmod','4755','/tmp/fixture')),
 ('not-chmod',('not-chmod','4755','/bin/sh')),
])
def test_setuid_rule_requires_shell_target_not_just_permission_digits(family,argv):assert not rules._setuid(rules._Command(family,argv))

def test_empty_tamper_arguments_do_not_match():assert not rules._tamper_argv([])
