#!/usr/bin/env python3
"""Writes ja4plus.dashboard.json, the dashboard the plugin ships (listed in
Arkime once the plugin's fields exist), with the widget helpers of Arkime's
release/dashboards/generate.py. Run from this directory with the Arkime source
tree beside it, or point ARKIME_DIR at it:
    ARKIME_DIR=../arkime python3 generate-dashboard.py"""
import json, os, sys

HERE = os.path.dirname(os.path.abspath(__file__))
ARKIME = os.environ.get('ARKIME_DIR', os.path.join(HERE, '..', 'arkime'))
sys.path.insert(0, os.path.join(ARKIME, 'release', 'dashboards'))
from generate import plain, nav, metric, table, sankey, sessions, A, add_i18n  # noqa: E402

# a session with any JA4+ fingerprint; the raw (_r) and latency delta fields
# are only set alongside these, so they need no term of their own
JA4_FIELDS = ['tls.ja4', 'tls.ja4s', 'http.ja4h', 'cert.ja4x', 'ssh.ja4ssh', 'tcp.ja4t', 'tcp.ja4ts',
              'tcp.ja4l', 'tcp.ja4ls', 'dhcp.ja4d', 'dhcp.ja4d6', 'ntp.ja4n']
ANY_JA4 = ' || '.join(f'{f} == EXISTS!' for f in JA4_FIELDS)

dash = plain('JA4+', 'JA4+ fingerprints (ja4plus plugin): TLS clients and servers, HTTP clients, certificates, SSH, TCP, DHCP and NTP', [
    nav(),
    metric('TLS clients (JA4)', expression='tls.ja4 == EXISTS!'), metric('TLS servers (JA4S)', expression='tls.ja4s == EXISTS!'),
    metric('HTTP clients (JA4H)', expression='http.ja4h == EXISTS!'), metric('SSH (JA4SSH)', expression='ssh.ja4ssh == EXISTS!'),
    table('tls.ja4', title='TLS client fingerprints (JA4)', metrics=['sessions', 'bytes'], sortMetric='sessions'),
    table('tls.ja4s', title='TLS server fingerprints (JA4S)', metrics=['sessions', 'bytes'], sortMetric='sessions'),
    sankey(['tls.ja4', 'tls.ja4s'], title='TLS client to server fingerprints'),
    table('http.ja4h', title='HTTP client fingerprints (JA4H)'), table('cert.ja4x', title='Certificate fingerprints (JA4X)'),
    table('ssh.ja4ssh', h=2, title='SSH fingerprints (JA4SSH)'), table('tcp.ja4t', h=2, title='TCP client fingerprints (JA4T)'),
    table('tcp.ja4ts', h=2, title='TCP server fingerprints (JA4TS)'), table('dhcp.ja4d', h=2, title='DHCP fingerprints (JA4D)'),
    table('ntp.ja4n', h=2, title='NTP fingerprints (JA4N)'), table('ip.src', h=2, metrics=['sessions', 'tls.ja4'], sortMetric='tls.ja4', agg='cardinality',
          expression='tls.ja4 == EXISTS!', title='Clients with the most JA4 fingerprints'),
    sessions(['ip.src', 'ip.dst', 'tls.ja4', 'tls.ja4s', 'http.ja4h', 'cert.ja4x', 'tcp.ja4t'], expression=ANY_JA4),
], folder=A, requires=['tls.ja4s'])

# what the dashboard shows, translated: add_i18n (generate.py) checks each
# language covers all of it and adds the x-pl one
I18N = {
    "de": {
        "JA4+": "JA4+",
        "JA4+ fingerprints (ja4plus plugin): TLS clients and servers, HTTP clients, certificates, SSH, TCP, DHCP and NTP": "JA4+-Fingerprints (ja4plus-Plugin): TLS-Clients und -Server, HTTP-Clients, Zertifikate, SSH, TCP, DHCP und NTP",
        "Analysis": "Analyse",
        "TLS clients (JA4)": "TLS-Clients (JA4)",
        "TLS servers (JA4S)": "TLS-Server (JA4S)",
        "HTTP clients (JA4H)": "HTTP-Clients (JA4H)",
        "SSH (JA4SSH)": "SSH (JA4SSH)",
        "TLS client fingerprints (JA4)": "TLS-Client-Fingerprints (JA4)",
        "TLS server fingerprints (JA4S)": "TLS-Server-Fingerprints (JA4S)",
        "TLS client to server fingerprints": "TLS-Client- zu Server-Fingerprints",
        "HTTP client fingerprints (JA4H)": "HTTP-Client-Fingerprints (JA4H)",
        "Certificate fingerprints (JA4X)": "Zertifikat-Fingerprints (JA4X)",
        "SSH fingerprints (JA4SSH)": "SSH-Fingerprints (JA4SSH)",
        "TCP client fingerprints (JA4T)": "TCP-Client-Fingerprints (JA4T)",
        "TCP server fingerprints (JA4TS)": "TCP-Server-Fingerprints (JA4TS)",
        "DHCP fingerprints (JA4D)": "DHCP-Fingerprints (JA4D)",
        "NTP fingerprints (JA4N)": "NTP-Fingerprints (JA4N)",
        "Clients with the most JA4 fingerprints": "Clients mit den meisten JA4-Fingerprints",
    },
    "es": {
        "JA4+": "JA4+",
        "JA4+ fingerprints (ja4plus plugin): TLS clients and servers, HTTP clients, certificates, SSH, TCP, DHCP and NTP": "Huellas JA4+ (plugin ja4plus): clientes y servidores TLS, clientes HTTP, certificados, SSH, TCP, DHCP y NTP",
        "Analysis": "Análisis",
        "TLS clients (JA4)": "Clientes TLS (JA4)",
        "TLS servers (JA4S)": "Servidores TLS (JA4S)",
        "HTTP clients (JA4H)": "Clientes HTTP (JA4H)",
        "SSH (JA4SSH)": "SSH (JA4SSH)",
        "TLS client fingerprints (JA4)": "Huellas de clientes TLS (JA4)",
        "TLS server fingerprints (JA4S)": "Huellas de servidores TLS (JA4S)",
        "TLS client to server fingerprints": "Huellas de cliente a servidor TLS",
        "HTTP client fingerprints (JA4H)": "Huellas de clientes HTTP (JA4H)",
        "Certificate fingerprints (JA4X)": "Huellas de certificados (JA4X)",
        "SSH fingerprints (JA4SSH)": "Huellas SSH (JA4SSH)",
        "TCP client fingerprints (JA4T)": "Huellas de clientes TCP (JA4T)",
        "TCP server fingerprints (JA4TS)": "Huellas de servidores TCP (JA4TS)",
        "DHCP fingerprints (JA4D)": "Huellas DHCP (JA4D)",
        "NTP fingerprints (JA4N)": "Huellas NTP (JA4N)",
        "Clients with the most JA4 fingerprints": "Clientes con más huellas JA4",
    },
    "et": {
        "JA4+": "JA4+",
        "JA4+ fingerprints (ja4plus plugin): TLS clients and servers, HTTP clients, certificates, SSH, TCP, DHCP and NTP": "JA4+ sõrmejäljed (ja4plus plugin): TLS-kliendid ja -serverid, HTTP-kliendid, sertifikaadid, SSH, TCP, DHCP ja NTP",
        "Analysis": "Analüüs",
        "TLS clients (JA4)": "TLS-kliendid (JA4)",
        "TLS servers (JA4S)": "TLS-serverid (JA4S)",
        "HTTP clients (JA4H)": "HTTP-kliendid (JA4H)",
        "SSH (JA4SSH)": "SSH (JA4SSH)",
        "TLS client fingerprints (JA4)": "TLS-klientide sõrmejäljed (JA4)",
        "TLS server fingerprints (JA4S)": "TLS-serverite sõrmejäljed (JA4S)",
        "TLS client to server fingerprints": "TLS-kliendi ja serveri sõrmejäljed",
        "HTTP client fingerprints (JA4H)": "HTTP-klientide sõrmejäljed (JA4H)",
        "Certificate fingerprints (JA4X)": "Sertifikaatide sõrmejäljed (JA4X)",
        "SSH fingerprints (JA4SSH)": "SSH sõrmejäljed (JA4SSH)",
        "TCP client fingerprints (JA4T)": "TCP-klientide sõrmejäljed (JA4T)",
        "TCP server fingerprints (JA4TS)": "TCP-serverite sõrmejäljed (JA4TS)",
        "DHCP fingerprints (JA4D)": "DHCP sõrmejäljed (JA4D)",
        "NTP fingerprints (JA4N)": "NTP sõrmejäljed (JA4N)",
        "Clients with the most JA4 fingerprints": "Enimate JA4 sõrmejälgedega kliendid",
    },
    "fr": {
        "JA4+": "JA4+",
        "JA4+ fingerprints (ja4plus plugin): TLS clients and servers, HTTP clients, certificates, SSH, TCP, DHCP and NTP": "Empreintes JA4+ (plugin ja4plus) : clients et serveurs TLS, clients HTTP, certificats, SSH, TCP, DHCP et NTP",
        "Analysis": "Analyse",
        "TLS clients (JA4)": "Clients TLS (JA4)",
        "TLS servers (JA4S)": "Serveurs TLS (JA4S)",
        "HTTP clients (JA4H)": "Clients HTTP (JA4H)",
        "SSH (JA4SSH)": "SSH (JA4SSH)",
        "TLS client fingerprints (JA4)": "Empreintes des clients TLS (JA4)",
        "TLS server fingerprints (JA4S)": "Empreintes des serveurs TLS (JA4S)",
        "TLS client to server fingerprints": "Empreintes client vers serveur TLS",
        "HTTP client fingerprints (JA4H)": "Empreintes des clients HTTP (JA4H)",
        "Certificate fingerprints (JA4X)": "Empreintes des certificats (JA4X)",
        "SSH fingerprints (JA4SSH)": "Empreintes SSH (JA4SSH)",
        "TCP client fingerprints (JA4T)": "Empreintes des clients TCP (JA4T)",
        "TCP server fingerprints (JA4TS)": "Empreintes des serveurs TCP (JA4TS)",
        "DHCP fingerprints (JA4D)": "Empreintes DHCP (JA4D)",
        "NTP fingerprints (JA4N)": "Empreintes NTP (JA4N)",
        "Clients with the most JA4 fingerprints": "Clients avec le plus d'empreintes JA4",
    },
    "ja": {
        "JA4+": "JA4+",
        "JA4+ fingerprints (ja4plus plugin): TLS clients and servers, HTTP clients, certificates, SSH, TCP, DHCP and NTP": "JA4+ フィンガープリント (ja4plus プラグイン): TLS クライアントとサーバー、HTTP クライアント、証明書、SSH、TCP、DHCP、NTP",
        "Analysis": "分析",
        "TLS clients (JA4)": "TLS クライアント (JA4)",
        "TLS servers (JA4S)": "TLS サーバー (JA4S)",
        "HTTP clients (JA4H)": "HTTP クライアント (JA4H)",
        "SSH (JA4SSH)": "SSH (JA4SSH)",
        "TLS client fingerprints (JA4)": "TLS クライアントのフィンガープリント (JA4)",
        "TLS server fingerprints (JA4S)": "TLS サーバーのフィンガープリント (JA4S)",
        "TLS client to server fingerprints": "TLS クライアントからサーバーへのフィンガープリント",
        "HTTP client fingerprints (JA4H)": "HTTP クライアントのフィンガープリント (JA4H)",
        "Certificate fingerprints (JA4X)": "証明書のフィンガープリント (JA4X)",
        "SSH fingerprints (JA4SSH)": "SSH フィンガープリント (JA4SSH)",
        "TCP client fingerprints (JA4T)": "TCP クライアントのフィンガープリント (JA4T)",
        "TCP server fingerprints (JA4TS)": "TCP サーバーのフィンガープリント (JA4TS)",
        "DHCP fingerprints (JA4D)": "DHCP フィンガープリント (JA4D)",
        "NTP fingerprints (JA4N)": "NTP フィンガープリント (JA4N)",
        "Clients with the most JA4 fingerprints": "JA4 フィンガープリントが最も多いクライアント",
    },
    "ko": {
        "JA4+": "JA4+",
        "JA4+ fingerprints (ja4plus plugin): TLS clients and servers, HTTP clients, certificates, SSH, TCP, DHCP and NTP": "JA4+ 핑거프린트 (ja4plus 플러그인): TLS 클라이언트와 서버, HTTP 클라이언트, 인증서, SSH, TCP, DHCP 및 NTP",
        "Analysis": "분석",
        "TLS clients (JA4)": "TLS 클라이언트 (JA4)",
        "TLS servers (JA4S)": "TLS 서버 (JA4S)",
        "HTTP clients (JA4H)": "HTTP 클라이언트 (JA4H)",
        "SSH (JA4SSH)": "SSH (JA4SSH)",
        "TLS client fingerprints (JA4)": "TLS 클라이언트 핑거프린트 (JA4)",
        "TLS server fingerprints (JA4S)": "TLS 서버 핑거프린트 (JA4S)",
        "TLS client to server fingerprints": "TLS 클라이언트-서버 핑거프린트",
        "HTTP client fingerprints (JA4H)": "HTTP 클라이언트 핑거프린트 (JA4H)",
        "Certificate fingerprints (JA4X)": "인증서 핑거프린트 (JA4X)",
        "SSH fingerprints (JA4SSH)": "SSH 핑거프린트 (JA4SSH)",
        "TCP client fingerprints (JA4T)": "TCP 클라이언트 핑거프린트 (JA4T)",
        "TCP server fingerprints (JA4TS)": "TCP 서버 핑거프린트 (JA4TS)",
        "DHCP fingerprints (JA4D)": "DHCP 핑거프린트 (JA4D)",
        "NTP fingerprints (JA4N)": "NTP 핑거프린트 (JA4N)",
        "Clients with the most JA4 fingerprints": "JA4 핑거프린트가 가장 많은 클라이언트",
    },
    "pt-BR": {
        "JA4+": "JA4+",
        "JA4+ fingerprints (ja4plus plugin): TLS clients and servers, HTTP clients, certificates, SSH, TCP, DHCP and NTP": "Impressões digitais JA4+ (plugin ja4plus): clientes e servidores TLS, clientes HTTP, certificados, SSH, TCP, DHCP e NTP",
        "Analysis": "Análise",
        "TLS clients (JA4)": "Clientes TLS (JA4)",
        "TLS servers (JA4S)": "Servidores TLS (JA4S)",
        "HTTP clients (JA4H)": "Clientes HTTP (JA4H)",
        "SSH (JA4SSH)": "SSH (JA4SSH)",
        "TLS client fingerprints (JA4)": "Impressões digitais de clientes TLS (JA4)",
        "TLS server fingerprints (JA4S)": "Impressões digitais de servidores TLS (JA4S)",
        "TLS client to server fingerprints": "Impressões digitais de cliente para servidor TLS",
        "HTTP client fingerprints (JA4H)": "Impressões digitais de clientes HTTP (JA4H)",
        "Certificate fingerprints (JA4X)": "Impressões digitais de certificados (JA4X)",
        "SSH fingerprints (JA4SSH)": "Impressões digitais SSH (JA4SSH)",
        "TCP client fingerprints (JA4T)": "Impressões digitais de clientes TCP (JA4T)",
        "TCP server fingerprints (JA4TS)": "Impressões digitais de servidores TCP (JA4TS)",
        "DHCP fingerprints (JA4D)": "Impressões digitais DHCP (JA4D)",
        "NTP fingerprints (JA4N)": "Impressões digitais NTP (JA4N)",
        "Clients with the most JA4 fingerprints": "Clientes com mais impressões digitais JA4",
    },
    "zh": {
        "JA4+": "JA4+",
        "JA4+ fingerprints (ja4plus plugin): TLS clients and servers, HTTP clients, certificates, SSH, TCP, DHCP and NTP": "JA4+ 指纹（ja4plus 插件）：TLS 客户端和服务器、HTTP 客户端、证书、SSH、TCP、DHCP 和 NTP",
        "Analysis": "分析",
        "TLS clients (JA4)": "TLS 客户端（JA4）",
        "TLS servers (JA4S)": "TLS 服务器（JA4S）",
        "HTTP clients (JA4H)": "HTTP 客户端（JA4H）",
        "SSH (JA4SSH)": "SSH（JA4SSH）",
        "TLS client fingerprints (JA4)": "TLS 客户端指纹（JA4）",
        "TLS server fingerprints (JA4S)": "TLS 服务器指纹（JA4S）",
        "TLS client to server fingerprints": "TLS 客户端到服务器指纹",
        "HTTP client fingerprints (JA4H)": "HTTP 客户端指纹（JA4H）",
        "Certificate fingerprints (JA4X)": "证书指纹（JA4X）",
        "SSH fingerprints (JA4SSH)": "SSH 指纹（JA4SSH）",
        "TCP client fingerprints (JA4T)": "TCP 客户端指纹（JA4T）",
        "TCP server fingerprints (JA4TS)": "TCP 服务器指纹（JA4TS）",
        "DHCP fingerprints (JA4D)": "DHCP 指纹（JA4D）",
        "NTP fingerprints (JA4N)": "NTP 指纹（JA4N）",
        "Clients with the most JA4 fingerprints": "JA4 指纹最多的客户端",
    },
}

for i, w in enumerate(dash['data']['widgets']):
    dash['data']['widgets'][i] = {'id': f'w{i}', **w}
add_i18n('ja4plus', dash, I18N)
out = os.path.join(HERE, 'ja4plus.dashboard.json')
with open(out, 'w') as f:
    f.write(json.dumps(dash, indent=2, ensure_ascii=False) + '\n')
print(f'wrote {out}')
