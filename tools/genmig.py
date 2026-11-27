#!/usr/bin/env python3
# NetDesk - Guido Cauli <guido.cauli@gmail.com>
# Genera le migrazioni SQLite e MySQL/MariaDB a partire da quelle PostgreSQL.
# Uso: python3 tools/genmig.py internal/store/migrations
import re, sys, os, glob

def conv(s, dialect):
    s = s.replace('dialetto PostgreSQL', 'dialetto ' + ('SQLite' if dialect == 'sqlite' else 'MySQL/MariaDB'))
    s = s.replace('CREATE INDEX ip_address_addr ON ip_address USING gist (address inet_ops);',
                  'CREATE INDEX ip_address_addr ON ip_address (family, address);')
    if dialect == 'sqlite':
        s = re.sub(r'\bBIGSERIAL PRIMARY KEY', 'INTEGER PRIMARY KEY AUTOINCREMENT', s)
        s = re.sub(r'\bUUID\b(?= PRIMARY| REFERENCES| NOT NULL|,|;|\n)', 'TEXT', s)
        s = s.replace('TIMESTAMPTZ', 'TEXT').replace('JSONB', 'TEXT').replace('MACADDR', 'TEXT')
        s = s.replace('  cidr         CIDR NOT NULL UNIQUE,', '  cidr         TEXT NOT NULL UNIQUE,\n  net_start    BLOB NOT NULL,\n  net_end      BLOB NOT NULL,')
        s = s.replace('  gateway      INET,', '  gateway      TEXT,')
        s = s.replace('  address      INET NOT NULL,', '  address      BLOB NOT NULL,')
        s = s.replace('BOOLEAN', 'INTEGER').replace('DEFAULT FALSE', 'DEFAULT 0')
    else:
        s = re.sub(r'\bBIGSERIAL PRIMARY KEY', 'BIGINT AUTO_INCREMENT PRIMARY KEY', s)
        s = re.sub(r'\bUUID\b(?= PRIMARY| REFERENCES| NOT NULL|,|;|\n)', 'CHAR(36)', s)
        s = s.replace('TIMESTAMPTZ', 'DATETIME(6)').replace('JSONB', 'JSON').replace('MACADDR', 'VARCHAR(17)')
        s = s.replace('  cidr         CIDR NOT NULL UNIQUE,', '  cidr         VARCHAR(49) NOT NULL UNIQUE,\n  net_start    VARBINARY(16) NOT NULL,\n  net_end      VARBINARY(16) NOT NULL,')
        s = s.replace('  gateway      INET,', '  gateway      VARCHAR(45),')
        s = s.replace('  address      INET NOT NULL,', '  address      VARBINARY(16) NOT NULL,')
        s = re.sub(r'\bTEXT\b', 'VARCHAR(255)', s)
        for col, typ in [('banner', 'TEXT'), ('old_value', 'TEXT'), ('new_value', 'TEXT'), ('remote_vteps', 'TEXT'),
                         ('cves', 'TEXT'), ('summary', 'TEXT'), ('note', 'TEXT'), ('ref_url', 'TEXT')]:
            s = re.sub(r'(  %s\s+)VARCHAR\(255\)' % col, r'\g<1>' + typ, s)
        # Colonne aggiunte con ALTER TABLE che devono restare TEXT.
        s = re.sub(r'(ADD COLUMN (?:notes|ack_note) )VARCHAR\(255\)', r'\1TEXT', s)
        for col in ('dn', 'value'):
            s = re.sub(r'(  %s\s+)VARCHAR\(255\)' % col, r'\g<1>VARCHAR(512)', s)
        s = s.replace('DROP TABLE', 'DROP TABLE IF EXISTS')
        # MySQL: DROP INDEX vuole la tabella
        s = re.sub(r'DROP INDEX (\w+);', lambda m: 'DROP INDEX %s ON %s;' % (m.group(1), INDEX_TABLE.get(m.group(1), '?')), s)
        s = mysql_fk(s)
    return s

INDEX_TABLE = {'interface_parent': 'interface', 'action_log_at': 'action_log', 'finding_subject': 'finding',
               'package_asset': 'package', 'vuln_match_asset': 'vuln_match'}

def mysql_fk(s):
    # MySQL ignora i REFERENCES in linea: li trasforma in FOREIGN KEY di tabella.
    out = []
    for block in re.split(r'(?=CREATE TABLE )', s):
        m = re.match(r'(CREATE TABLE \w+ \(\n)(.*?)(\n\);)(.*)', block, re.S)
        if not m:
            out.append(block); continue
        head, body, close, rest = m.groups()
        fks = []
        def repl(mm):
            fks.append('  FOREIGN KEY (%s) REFERENCES %s' % (mm.group(1), mm.group(3)))
            return mm.group(0).replace(' REFERENCES ' + mm.group(3), '')
        body = re.sub(r'^  (\w+)(\s+[^\n]*?) REFERENCES (\w+\(\w+\))', repl, body, flags=re.M)
        if fks:
            body = body.rstrip() + ',\n' + ',\n'.join(fks)
        out.append(head + body + close + rest)
    return ''.join(out)

base = sys.argv[1]
for p in sorted(glob.glob(os.path.join(base, 'postgres', '*.sql'))):
    src = open(p).read()
    for d in ('sqlite', 'mysql'):
        open(os.path.join(base, d, os.path.basename(p)), 'w').write(conv(src, d))
