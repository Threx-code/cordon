"""The resolver that records what a detonated install tried to look up.

A tiny resolver on 127.0.0.1:53 inside the networkless container: it writes each queried name to a
log and answers NXDOMAIN. Nothing is ever forwarded - the container has no network - so its only
effect is the record. One script per ecosystem, in the runtime that ecosystem's image already has.

Kept apart from `observe.py`, which names the credential and shell files whose creation is an
observation: the scanner's composite rules read a file as a whole, and this module's socket next to
that vocabulary looks like code that reads credentials and sends them somewhere. It does neither.
"""

from __future__ import annotations

from typing import Final


class DnsRecorder:
    #: Where the recorder is written inside the container, and where it writes what it saw.
    PATH: Final = "/opt/cordon/dnslog"
    #: In the root-only run directory: the install, which runs as another user, can neither read
    #: nor rewrite the record of what it looked up (`package.md` PK-01).
    LOG: Final = "/cordon-run/dns"
    MAX_BYTES: Final = 64 << 10

    SCRIPTS: Final = {
        "npm": (
            "const dgram=require('dgram'),fs=require('fs'),out=process.argv[2],s=dgram.createSocket('udp4');\n"
            "s.on('message',(m,r)=>{try{let i=12,l=[];while(i<m.length&&m[i]){const n=m[i];"
            "l.push(m.slice(i+1,i+1+n).toString('latin1'));i+=n+1;}"
            "fs.appendFileSync(out,l.join('.').slice(0,253)+'\\n');"
            "const a=Buffer.from(m.slice(0,512));a[2]=0x81;a[3]=0x83;s.send(a,r.port,r.address);}catch(e){}});\n"
            "s.bind(53,'127.0.0.1');\n"
        ),
        "pypi": (
            "import socket, sys\n"
            "s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
            "s.bind(('127.0.0.1', 53))\n"
            "while True:\n"
            "    m, a = s.recvfrom(512)\n"
            "    try:\n"
            "        i, labels = 12, []\n"
            "        while i < len(m) and m[i]:\n"
            "            n = m[i]; labels.append(m[i + 1:i + 1 + n].decode('latin1')); i += n + 1\n"
            "        open(sys.argv[1], 'a').write('.'.join(labels)[:253] + '\\n')\n"
            "        r = bytearray(m); r[2], r[3] = 0x81, 0x83; s.sendto(bytes(r), a)\n"
            "    except Exception:\n"
            "        pass\n"
        ),
        "rubygems": (
            "require 'socket'\n"
            "s = UDPSocket.new\n"
            "s.bind('127.0.0.1', 53)\n"
            "loop do\n"
            "  m, a = s.recvfrom(512)\n"
            "  begin\n"
            "    i, labels = 12, []\n"
            "    while i < m.bytesize && m.getbyte(i) != 0\n"
            "      n = m.getbyte(i); labels << m.byteslice(i + 1, n).force_encoding('BINARY'); i += n + 1\n"
            "    end\n"
            "    File.open(ARGV[0], 'a') { |f| f.write(labels.join('.')[0, 253] + \"\\n\") }\n"
            "    r = m.dup; r.setbyte(2, 0x81); r.setbyte(3, 0x83); s.send(r, 0, a[3], a[1])\n"
            "  rescue StandardError\n"
            "  end\n"
            "end\n"
        ),
    }

    COMMANDS: Final = {"npm": f"node {PATH}", "pypi": f"python3 {PATH}", "rubygems": f"ruby {PATH}"}

    #: The recorder in each runtime an image can have; a runtime without its own script here has none to run.
    PERL: Final = (
        "use strict; use warnings; use IO::Socket::INET;\n"
        "my $out = shift @ARGV;\n"
        "my $s = IO::Socket::INET->new(Proto => 'udp', LocalAddr => '127.0.0.1', LocalPort => 53) or die;\n"
        "while (1) {\n"
        "  my $m; $s->recv($m, 512) or next;\n"
        "  my ($i, @labels) = (12);\n"
        "  while ($i < length($m) && ord(substr($m, $i, 1))) {\n"
        "    my $n = ord(substr($m, $i, 1));\n"
        "    push @labels, substr($m, $i + 1, $n); $i += $n + 1;\n"
        "  }\n"
        "  if (open(my $f, '>>', $out)) { print $f substr(join('.', @labels), 0, 253), \"\\n\"; close $f; }\n"
        '  substr($m, 2, 2) = "\\x81\\x83";\n'
        "  $s->send($m);\n"
        "}\n"
    )
    RUNTIME_SCRIPTS: Final = {
        "node": SCRIPTS["npm"],
        "python3": SCRIPTS["pypi"],
        "ruby": SCRIPTS["rubygems"],
        "perl": PERL,
    }
    RUNTIME_COMMANDS: Final = {
        "node": f"node {PATH}",
        "python3": f"python3 {PATH}",
        "ruby": f"ruby {PATH}",
        "perl": f"perl {PATH}",
    }

    @classmethod
    def runtime_of(cls, ecosystem: str) -> str:
        """The runtime the ecosystem's image records lookups in: the run table's, or the one `observe.py` names."""
        from cordon_sandbox.runs import EcosystemRuns

        run = EcosystemRuns.TABLE.get(ecosystem)
        if run is not None:
            return run.runtime
        return {"npm": "node", "pypi": "python3", "rubygems": "ruby"}[ecosystem]

    @classmethod
    def script_for(cls, ecosystem: str) -> str:
        return cls.RUNTIME_SCRIPTS[cls.runtime_of(ecosystem)]

    @classmethod
    def command_for(cls, ecosystem: str) -> str:
        return cls.RUNTIME_COMMANDS[cls.runtime_of(ecosystem)]
