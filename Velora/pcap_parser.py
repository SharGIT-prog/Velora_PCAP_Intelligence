from scapy.all import rdpcap, IP, IPv6, TCP, UDP, DNS, ARP, ICMP
from collections import defaultdict
from datetime import datetime
import struct
import re

# ═══════════════════════════════════════════════════════════════════════════════
# DOMAIN CLASSIFICATION
# ═══════════════════════════════════════════════════════════════════════════════

# ── Local / mDNS / link-local junk — never a real website ────────────────────
LOCAL_DOMAIN_PATTERNS = [
    r'\.local$', r'\.lan$', r'\.internal$', r'\.home$', r'\.arpa$',
    r'\.invalid$', r'\.localhost$', r'\.example$', r'\.test$',
    r'^_[a-z]',          # mDNS service records: _tcp, _udp, _http, _spotify, etc.
    r'^\d+\.\d+\.\d+\.\d+$',  # raw IPv4
    r'^[0-9a-f:]+$',     # raw IPv6
    r'wpad\.',           # Web Proxy Auto-Discovery
]

# ── Apex domains that are PURELY infrastructure, never user-visited ───────────
INFRA_APEX_DOMAINS = {
    # ── Google infra (NOT google.com / youtube.com themselves) ──
    'googleapis.com', 'gstatic.com', 'googlevideo.com',
    'googletagmanager.com', 'googletagservices.com',
    'doubleclick.net', 'ggpht.com',
    'gvt1.com', 'gvt2.com', 'me.gvt1.com',
    'googleusercontent.com', '1e100.net',
    'google-analytics.com', 'googleadservices.com',
    'googlesyndication.com', 'recaptcha.net',
    'clients1.google.com', 'clients2.google.com', 'clients4.google.com',

    # ── Cloudflare infra (NOT cloudflare.com the website) ──
    'cloudflareinsights.com', 'cloudflare-dns.com',
    'cloudflare.net',

    # ── Generic CDN providers ──
    'fastly.net', 'fastlylb.net',
    'akamaihd.net', 'akamaiedge.net', 'akamai.net',
    'akamaitechnologies.com', 'akamaized.net', 'edgekey.net',
    'cloudfront.net',
    'edgesuite.net', 'edgecastcdn.net',
    'llnwd.net',         # Limelight Networks
    'cachefly.net',
    'footprint.net',
    'hwcdn.net',         # Highwinds
    'r.worldssl.net',
    'cdn77.org', 'cdn77.com',
    'b-cdn.net',         # BunnyCDN
    'bunnycdn.com',
    'b-cdn.com',
    'keycdn.com',
    'azureedge.net', 'trafficmanager.net',
    'vo.msecnd.net',

    # ── AWS / Azure / GCP infra hostnames ──
    'amazonaws.com', 'windows.net',
    'awsdns-01.com', 'awsdns-02.com', 'awsdns-03.com', 'awsdns-04.com',
    'awsdns-01.net', 'awsdns-02.net', 'awsdns-03.net', 'awsdns-04.net',
    'awsdns-01.org', 'awsdns-02.org', 'awsdns-03.org', 'awsdns-04.org',
    'awsdns-01.co.uk', 'awsdns-02.co.uk',
    'compute.amazonaws.com',

    # ── Browser / OS background services ──
    'msftncsi.com', 'msedge.net', 'msftconnecttest.com',
    'ctldl.windowsupdate.com',
    'safebrowsing.googleapis.com',
    'ocsp.digicert.com', 'ocsp.pki.goog', 'crl.pki.goog',
    'ocsp.comodoca.com', 'ocsp.sectigo.com',
    'dl.delivery.mp.microsoft.com',
    'config.edge.skype.com',
    'settings-win.data.microsoft.com',

    # ── Analytics / error tracking ──
    'bugsnag.com', 'sentry.io', 'newrelic.com', 'nr-data.net', 'nr-assets.net',
    'datadoghq.com', 'mixpanel.com',
    'segment.io', 'segment.com',
    'amplitude.com', 'hotjar.com',
    'fullstory.com', 'logrocket.com',
    'heap.io', 'heapanalytics.com',
    'clarity.ms',         # Microsoft Clarity
    'crazyegg.com',
    'mouseflow.com',
    'inspectlet.com',
    'luckyorange.com',
    'quantserve.com',
    'scorecardresearch.com',
    'comscore.com',

    # ── Ad networks / programmatic ──
    'adnxs.com', 'adsrvr.org', 'rubiconproject.com',
    'openx.net', 'pubmatic.com', 'taboola.com',
    'outbrain.com', 'criteo.com', 'criteo.net',
    'casalemedia.com', 'contextweb.com',
    'bidswitch.net', 'turn.com', 'mathtag.com',
    'advertising.com', 'adform.net',
    'smartadserver.com', 'rlcdn.com',

    # ── CRM / support chat ──
    'intercom.io', 'intercom.com', 'crisp.chat',
    'zendesk.com', 'zopim.com',
    'freshdesk.com', 'freshchat.com',
    'hubspot.com', 'hs-scripts.com', 'hs-analytics.net',
    'hsforms.net', 'hsforms.com',

    # ── GitHub sub-services (not github.com itself) ──
    'githubcopilot.com', 'individual.githubcopilot.com',
    'copilot-proxy.githubusercontent.com',
    'alive.github.com', 'api.github.com',
    'codeload.github.com',
    'objects.githubusercontent.com',
    'raw.githubusercontent.com',
    'avatars.githubusercontent.com',
    'assets-cdn.github.com',

    # ── Spotify CDN / asset infrastructure ──
    'scdn.co',           # Spotify CDN
    'spotifycdn.com',    # Spotify CDN
    'pscdn.co',          # Podcast CDN (Spotify)
    'audio-ak-spotify-com.akamaized.net',

    # ── YouTube / Google video infra ──
    'ytimg.com',         # YouTube image CDN
    'yt3.ggpht.com',
    'youtubei.googleapis.com',
    'youtube-nocookie.com',  # embed-only, not user navigation

    # ── Meta / Facebook infra ──
    'fbcdn.net',         # Facebook CDN
    'akamaihd.net',
    'facebook.net',      # FB pixel / SDK (not facebook.com itself)

    # ── Apple infra ──
    'mzstatic.com',      # Apple CDN (App Store assets)
    'apple-dns.net',
    'icloud-content.com',
    'icloud.com.cn',
    'apzones.com',

    # ── Twitter/X infra ──
    'twimg.com',         # Twitter image CDN
    't.co',              # Twitter shortlink (redirect-only)

    # ── Misc infra ──
    'st-panel-api.com', 'appbox.space', 'appbox.eu',
    'nr-data.net',
    'jsdelivr.net',      # JS CDN
    'unpkg.com',         # JS CDN
    'cdnjs.cloudflare.com',
    'bootstrapcdn.com',
    'fontawesome.com',
    'fonts.gstatic.com',
    'fonts.googleapis.com',
    'use.typekit.net', 'p.typekit.net',
    'ajax.googleapis.com',
    'maps.googleapis.com',
    'maps.gstatic.com',
    'ssl.gstatic.com',
    'www.gstatic.com',
}

# ── Subdomain patterns that are always infra, regardless of apex ──────────────
# These are checked against the FULL fqdn (not just apex)
INFRA_SUBDOMAIN_PATTERNS = [
    r'^api\.', r'^apis\.', r'^api\d+\.',
    r'^cdn\.', r'^cdn\d+\.', r'^static\.', r'^static\d+\.',
    r'^assets\.', r'^asset\d+\.', r'^media\.', r'^media\d+\.',
    r'^img\.', r'^img\d+\.', r'^images\.', r'^image\d+\.',
    r'^s\d+\.', r'^m\d+\.',      # s1. s2. m1. etc  (asset servers)
    r'^fonts?\.', r'^js\.', r'^css\.', r'^files?\.',
    r'^s3\.', r'^storage\.', r'^data\.',
    r'^auth\.', r'^oauth\.', r'^sso\.',
    r'^login\.', r'^accounts?\.',
    r'^notify\.', r'^notifications?\.',
    r'^telemetry\.', r'^analytics\.', r'^metrics\.', r'^stats?\.',
    r'^log(ging)?\.', r'^error(s)?\.', r'^crash(es)?\.', r'^bug(s)?report\.',
    r'^update(s)?\.', r'^upgrade\.', r'^sync\.',
    r'^push\.', r'^pull\.', r'^relay\.',
    r'^ws\.', r'^wss\.', r'^socket(s)?\.', r'^realtime\.',
    r'^edge\.', r'^gateway\.', r'^proxy\.',
    r'^mail\.', r'^smtp\.', r'^imap\.', r'^pop\.', r'^mx\.',
    r'^content-autofill\.', r'^safebrowsing\.',
    r'^ocsp\.', r'^crl\.', r'^pki\.',
    r'^dl\.', r'^download(s)?\.', r'^delivery\.',
    r'^video\.', r'^audio\.', r'^stream(ing)?\.', r'^live\.',  # streaming infra subdomains
    r'^embed\.', r'^widget\.',
    r'^events?\.',    # event tracking
    r'^pixel\.',      # tracking pixel
    r'^tracker?\.',
    r'^beacon\.',
    r'^click\.',      # ad click tracking
    r'^ads?\.',
    r'^ad\d+\.',
]

# ── Apex domain suffixes that indicate CDN/hosting, never a real site ─────────
INFRA_APEX_SUFFIXES = [
    r'cdn\.net$', r'cdn\.com$', r'cdn\.co$',
    r'cdn\d*\.[a-z]{2,}$',
    r'-cdn\.[a-z]{2,}$',
    r'\.akamaized\.net$', r'\.akamaihd\.net$',
    r'\.cloudfront\.net$', r'\.fastly\.net$',
    r'\.b-cdn\.net$', r'\.keycdn\.com$',
    r'\.llnwd\.net$', r'\.edgecastcdn\.net$',
    r'\.hwcdn\.net$', r'\.cachefly\.net$',
    r'\.edgesuite\.net$',
]

# Two-part ccTLD second levels
MULTI_PART_TLDS = {
    'co.uk', 'co.in', 'co.jp', 'co.nz', 'co.za', 'co.au', 'co.kr',
    'com.au', 'com.br', 'com.ar', 'com.mx', 'com.sg', 'com.tr', 'com.hk',
    'net.au', 'org.au', 'org.uk', 'me.uk', 'ltd.uk', 'plc.uk',
    'ac.uk', 'gov.uk', 'gov.au', 'gov.in', 'nic.in',
}


def get_apex_domain(domain_str):
    if not domain_str:
        return None
    d = domain_str.strip().lower().rstrip('.')
    parts = d.split('.')
    if len(parts) < 2:
        return d
    if len(parts) >= 3 and '.'.join(parts[-2:]) in MULTI_PART_TLDS:
        return '.'.join(parts[-3:])
    return '.'.join(parts[-2:])


def is_local_or_garbage(fqdn):
    """Returns True for mDNS, link-local, wpad, raw IPs, etc."""
    if not fqdn:
        return True
    f = fqdn.strip().lower().rstrip('.')
    for pat in LOCAL_DOMAIN_PATTERNS:
        if re.search(pat, f):
            return True
    return False


def is_infra_domain(fqdn):
    """Returns True if fqdn is infrastructure/CDN/API — not something a user consciously navigated to."""
    if not fqdn:
        return True
    fqdn = fqdn.strip().lower().rstrip('.')

    # Local garbage first
    if is_local_or_garbage(fqdn):
        return True

    apex = get_apex_domain(fqdn)

    # Exact apex match in blocklist
    if apex in INFRA_APEX_DOMAINS:
        return True

    # Full fqdn in blocklist (handles entries like 'ocsp.digicert.com' added as full fqdn)
    if fqdn in INFRA_APEX_DOMAINS:
        return True

    # CDN suffix patterns on the full fqdn
    for pat in INFRA_APEX_SUFFIXES:
        if re.search(pat, fqdn):
            return True

    # Infra subdomain pattern on the full fqdn
    for pat in INFRA_SUBDOMAIN_PATTERNS:
        if re.match(pat, fqdn):
            return True

    return False


def is_user_facing(fqdn):
    return not is_infra_domain(fqdn)


# ═══════════════════════════════════════════════════════════════════════════════
# GHOST SESSION DETECTION
# A "ghost" is a domain that appeared in DNS or passive traffic but was never
# actively browsed — no TCP SYN to port 80/443 from the local machine.
# ═══════════════════════════════════════════════════════════════════════════════

def classify_session_reality(indices, packets):
    """
    Returns (is_ghost, reason_string).
    A ghost session has DNS / cached data but no real browser navigation.
    """
    has_tcp_connect = False     # SYN to 80 or 443
    has_tls_handshake = False   # TLS ClientHello
    dns_only = True
    dns_count = 0
    tcp_count = 0

    for idx in indices:
        pkt = packets[idx - 1]
        if pkt.haslayer(DNS):
            dns_count += 1
            continue
        if pkt.haslayer(TCP):
            dns_only = False
            tcp_count += 1
            flags = pkt[TCP].flags
            dport = pkt[TCP].dport
            sport = pkt[TCP].sport
            # SYN (not SYN-ACK) toward a web port
            if (flags & 0x02) and not (flags & 0x10):
                if dport in (80, 443, 8080, 8443):
                    has_tcp_connect = True
            # TLS ClientHello
            if pkt.haslayer('Raw'):
                raw = bytes(pkt['Raw'])
                if len(raw) > 5 and raw[0] == 0x16 and raw[5] == 0x01:
                    has_tls_handshake = True
        if pkt.haslayer(UDP) and not pkt.haslayer(DNS):
            dns_only = False

    if dns_only and dns_count > 0 and tcp_count == 0:
        return (True, "DNS-only — your browser looked up this domain (likely a cached/prefetch lookup) but never actually opened it")

    if not has_tcp_connect and not has_tls_handshake and tcp_count > 0:
        return (True, "Background activity — packets seen for this domain but no web connection was initiated (possibly a browser background check or push notification)")

    if dns_count > 0 and not has_tcp_connect and not has_tls_handshake:
        return (True, "Pre-fetch or cache — the domain was resolved by DNS but no page was loaded (common for browser link pre-fetching or cached connections)")

    return (False, "")


# ═══════════════════════════════════════════════════════════════════════════════
# SNI EXTRACTION
# ═══════════════════════════════════════════════════════════════════════════════

def extract_sni(data):
    try:
        if len(data) < 5 or data[0] != 0x16:
            return None
        record_len = struct.unpack('!H', data[3:5])[0]
        if len(data) < 5 + record_len:
            return None
        hs = data[5:]
        if hs[0] != 0x01:
            return None
        pos = 38
        session_id_len = hs[pos]
        pos += 1 + session_id_len
        cs_len = struct.unpack('!H', hs[pos:pos+2])[0]
        pos += 2 + cs_len
        comp_len = hs[pos]
        pos += 1 + comp_len
        if pos + 2 > len(hs):
            return None
        ext_total = struct.unpack('!H', hs[pos:pos+2])[0]
        pos += 2
        end = pos + ext_total
        while pos + 4 <= end:
            ext_type = struct.unpack('!H', hs[pos:pos+2])[0]
            ext_len = struct.unpack('!H', hs[pos+2:pos+4])[0]
            pos += 4
            if ext_type == 0:
                if pos + 5 <= end:
                    name_len = struct.unpack('!H', hs[pos+3:pos+5])[0]
                    return hs[pos+5:pos+5+name_len].decode('utf-8', errors='ignore')
            pos += ext_len
    except Exception:
        pass
    return None


# ═══════════════════════════════════════════════════════════════════════════════
# PACKET DETAILS
# ═══════════════════════════════════════════════════════════════════════════════

def parse_packet_details(pkt, idx):
    src, dst = "Link Layer", "Link Layer"
    if pkt.haslayer(IP):
        src, dst = pkt[IP].src, pkt[IP].dst
    elif pkt.haslayer(IPv6):
        src, dst = pkt[IPv6].src, pkt[IPv6].dst
    elif pkt.haslayer(ARP):
        src, dst = pkt[ARP].psrc, pkt[ARP].pdst

    proto = "OTHER"
    info = f"Length: {len(pkt)} bytes"

    if pkt.haslayer(DNS):
        proto = "DNS"
        try:
            q = pkt[DNS].qd.qname.decode('utf-8', errors='ignore').rstrip('.') if pkt[DNS].qd else '?'
        except Exception:
            q = '?'
        info = f"DNS {'Response' if pkt[DNS].qr == 1 else 'Query'}: {q}"
    elif pkt.haslayer(TCP):
        is_tls = (pkt[TCP].dport in (443, 8443) or pkt[TCP].sport in (443, 8443))
        if pkt.haslayer('Raw'):
            raw = bytes(pkt['Raw'])
            if raw and raw[0] == 0x16:
                is_tls = True
        proto = "TLS" if is_tls else "TCP"
        flags_int = pkt[TCP].flags
        flag_names = []
        if flags_int & 0x02: flag_names.append('SYN')
        if flags_int & 0x10: flag_names.append('ACK')
        if flags_int & 0x01: flag_names.append('FIN')
        if flags_int & 0x04: flag_names.append('RST')
        if flags_int & 0x08: flag_names.append('PSH')
        if flags_int & 0x20: flag_names.append('URG')
        flag_str = '+'.join(flag_names) if flag_names else 'NONE'
        info = f"{proto} {pkt[TCP].sport} → {pkt[TCP].dport} [{flag_str}] seq={pkt[TCP].seq}"
    elif pkt.haslayer(UDP):
        proto = "UDP"
        info = f"UDP {pkt[UDP].sport} → {pkt[UDP].dport}"
    elif pkt.haslayer(ARP):
        proto = "ARP"
        op = "Request" if pkt[ARP].op == 1 else "Reply"
        info = f"ARP {op}: Who has {pkt[ARP].pdst}? Tell {pkt[ARP].psrc}"
    elif pkt.haslayer(ICMP):
        proto = "ICMP"
        t = pkt[ICMP].type
        info = f"ICMP Type {t} ({'Echo Request' if t==8 else 'Echo Reply' if t==0 else 'Unreachable' if t==3 else str(t)})"

    return {
        'id': idx,
        'time': datetime.fromtimestamp(float(pkt.time)).strftime('%H:%M:%S.%f')[:-3],
        'src': src,
        'dst': dst,
        'protocol': proto,
        'length': len(pkt),
        'info': info
    }


# ═══════════════════════════════════════════════════════════════════════════════
# PROTOCOL FLOW BUILDER
# ═══════════════════════════════════════════════════════════════════════════════

def generate_protocol_flows(indices, packets, domain, dns_indices):
    proto_packets = defaultdict(list)
    dns_queries = []

    for idx in indices:
        pkt = packets[idx - 1]

        if pkt.haslayer(DNS):
            proto_packets['DNS'].append(pkt)
            try:
                if pkt[DNS].qd:
                    q = pkt[DNS].qd.qname.decode('utf-8', errors='ignore').rstrip('.')
                    dns_queries.append(q)
            except Exception:
                pass

        if pkt.haslayer(ARP):
            proto_packets['ARP'].append(pkt)

        if pkt.haslayer(ICMP):
            proto_packets['ICMP'].append(pkt)

        if pkt.haslayer(TCP):
            is_tls = (pkt[TCP].dport in (443, 8443) or pkt[TCP].sport in (443, 8443))
            if pkt.haslayer('Raw'):
                raw = bytes(pkt['Raw'])
                if raw and raw[0] == 0x16:
                    is_tls = True
                try:
                    text = raw.decode('utf-8', errors='ignore')
                    if text.startswith(('GET ', 'POST ', 'PUT ', 'HEAD ')):
                        pass  # plain HTTP
                except Exception:
                    pass
            if is_tls:
                proto_packets['TLS'].append(pkt)
            else:
                proto_packets['TCP'].append(pkt)

        if pkt.haslayer(UDP) and not pkt.haslayer(DNS):
            proto_packets['UDP'].append(pkt)

    flows = {}

    # ── DNS ──────────────────────────────────────────────────────────────────
    if proto_packets['DNS']:
        unique_q = list(dict.fromkeys(dns_queries))[:6]
        q_list = ', '.join(unique_q) if unique_q else domain
        response_count = sum(1 for p in proto_packets['DNS'] if p[DNS].qr == 1)
        query_count = len(proto_packets['DNS']) - response_count

        sequence = []
        if query_count:
            sequence.append(f"Your computer asks the DNS server: \"What is the IP address of {domain}?\"")
        if response_count:
            sequence.append(f"DNS server replies with the numeric IP address of {domain}")
        if not sequence:
            sequence = [f"DNS lookup for {domain}"]

        flows['DNS'] = {
            'sequence': sequence,
            'explanation': (
                f"Before your browser could connect to {domain}, it first had to find out where on the internet "
                f"that website lives. This is done via DNS — the internet's phone book. Your computer sent "
                f"{query_count} DNS {'query' if query_count == 1 else 'queries'} asking for the IP address of "
                f"{q_list if len(q_list) < 80 else domain}. "
                f"The DNS server responded {response_count} {'time' if response_count == 1 else 'times'} with "
                f"the numeric addresses, allowing your browser to know exactly which server to connect to next."
            ),
            'packet_count': len(proto_packets['DNS'])
        }

    # ── ARP ──────────────────────────────────────────────────────────────────
    if proto_packets['ARP']:
        requests = [p for p in proto_packets['ARP'] if p[ARP].op == 1]
        replies  = [p for p in proto_packets['ARP'] if p[ARP].op == 2]
        sequence = []
        if requests:
            sequence.append("Your computer broadcasts: \"Who on this network is my router/gateway?\"")
        if replies:
            sequence.append("Router responds with its hardware (MAC) address")
        if not sequence:
            sequence = ["Local network hardware address resolution"]

        flows['ARP'] = {
            'sequence': sequence,
            'explanation': (
                f"ARP happens entirely within your home or office network — it never reaches {domain} or the "
                f"internet. Before your computer could send packets toward {domain}, it needed to hand those "
                f"packets to your router. ARP is how your computer says \"Hey, which device on my local network "
                f"is the gateway?\" and gets back the router's hardware MAC address. Think of it as asking your "
                f"neighbour to drop a letter at the post office — you need to find your neighbour first."
            ),
            'packet_count': len(proto_packets['ARP'])
        }

    # ── TLS / HTTPS ───────────────────────────────────────────────────────────
    if proto_packets['TLS']:
        tls_pkts = proto_packets['TLS']
        versions_seen = set()
        sni_seen = set()
        for p in tls_pkts:
            if p.haslayer('Raw'):
                raw = bytes(p['Raw'])
                if len(raw) >= 10 and raw[0] == 0x16:
                    ver = struct.unpack('!H', raw[1:3])[0]
                    if   ver == 0x0304: versions_seen.add('TLS 1.3')
                    elif ver == 0x0303: versions_seen.add('TLS 1.2')
                    elif ver == 0x0302: versions_seen.add('TLS 1.1')
                sni = extract_sni(raw)
                if sni:
                    sni_seen.add(sni)

        tls_version = ', '.join(versions_seen) if versions_seen else 'TLS'
        sni_info = list(sni_seen)[:3]
        handshake_pkts = [p for p in tls_pkts if p.haslayer('Raw') and bytes(p['Raw'])[0:1] == b'\x16']
        data_pkts = len(tls_pkts) - len(handshake_pkts)

        sequence = [
            f"Your browser sends a \"Client Hello\" to {domain}'s server, listing supported cipher suites",
            f"{domain}'s server responds with \"Server Hello\" and sends its TLS certificate",
            "Your browser validates the certificate (checks it's signed by a trusted authority)",
            "Both sides perform a cryptographic key exchange — the actual key never travels over the wire",
            f"Encrypted {tls_version} tunnel established — all traffic is now unreadable to eavesdroppers",
            f"{data_pkts} encrypted data packets exchanged (webpage content, API responses, etc.)"
        ]

        flows['TLS/HTTPS'] = {
            'sequence': sequence,
            'explanation': (
                f"All communication with {domain} was encrypted using {tls_version}. "
                f"The TLS handshake is a security ceremony that happens before any real data is sent — "
                f"your browser and {domain}'s server agree on encryption settings and exchange keys without "
                f"ever transmitting the actual key (using Diffie-Hellman key exchange). "
                + (f"The SNI extension revealed the target hostname ({', '.join(sni_info)}) in the ClientHello — "
                   f"this is visible even in encrypted traffic. " if sni_info else "")
                + f"After the handshake, all {data_pkts} data packets are encrypted. "
                  f"Wireshark can see they exist but cannot read their content."
            ),
            'packet_count': len(proto_packets['TLS'])
        }

    # ── TCP (plain / non-TLS) ─────────────────────────────────────────────────
    if proto_packets['TCP']:
        tcp_pkts = proto_packets['TCP']
        syn_pkts     = [p for p in tcp_pkts if (p[TCP].flags & 0x02) and not (p[TCP].flags & 0x10)]
        syn_ack_pkts = [p for p in tcp_pkts if (p[TCP].flags & 0x12) == 0x12]
        fin_pkts     = [p for p in tcp_pkts if p[TCP].flags & 0x01]
        rst_pkts     = [p for p in tcp_pkts if p[TCP].flags & 0x04]
        data_pkts    = [p for p in tcp_pkts if p.haslayer('Raw')]
        ports_used   = set()
        for p in tcp_pkts:
            ports_used.add(p[TCP].dport)
            ports_used.add(p[TCP].sport)

        sequence = []
        if syn_pkts:
            sequence.append(f"SYN: Your computer initiates connection to {domain}'s server")
        if syn_ack_pkts:
            sequence.append(f"SYN-ACK: {domain}'s server acknowledges and accepts the connection")
        if syn_pkts or syn_ack_pkts:
            sequence.append("ACK: Your computer confirms — TCP 3-way handshake complete, connection open")
        if data_pkts:
            sequence.append(f"{len(data_pkts)} data segments exchanged (requests and responses)")
        if fin_pkts:
            sequence.append(f"FIN: Orderly teardown — {len(fin_pkts)} FIN packet(s) initiated graceful close")
        if rst_pkts:
            sequence.append(f"RST: {len(rst_pkts)} connection(s) abruptly reset (server refused or timed out)")
        if not sequence:
            sequence = [f"TCP session with {domain}"]

        http_detail = ""
        if 80 in ports_used or 8080 in ports_used:
            http_detail = (f" Traffic on port 80 indicates unencrypted HTTP — the full webpage content is readable "
                           f"in Wireshark. Modern sites typically use this only to redirect to HTTPS.")

        flows['TCP'] = {
            'sequence': sequence,
            'explanation': (
                f"TCP is the reliable delivery layer underlying all web traffic to {domain}. "
                f"Think of it as certified mail: every packet sent gets an acknowledgement (ACK), and lost "
                f"packets are automatically retransmitted. The 3-way handshake (SYN → SYN-ACK → ACK) is TCP's "
                f"\"Are you there? — Yes! — Great, let's talk.\" "
                f"This session had {len(syn_pkts)} connection(s) opened and {len(fin_pkts)} closed gracefully."
                + http_detail
            ),
            'packet_count': len(proto_packets['TCP'])
        }

    # ── UDP (non-DNS) ─────────────────────────────────────────────────────────
    if proto_packets['UDP']:
        udp_pkts   = proto_packets['UDP']
        ports_used = set()
        for p in udp_pkts:
            ports_used.add(p[UDP].dport)
            ports_used.add(p[UDP].sport)
        is_quic = bool(443 in ports_used or 8443 in ports_used)

        if is_quic:
            sequence = [
                f"Browser attempts QUIC (HTTP/3) connection to {domain} over UDP port 443",
                "QUIC combines TLS handshake + connection setup in a single round trip (faster than TCP+TLS)",
                f"Encrypted QUIC data streams carry webpage content from {domain}",
                "If QUIC fails, browser falls back to TCP+TLS automatically"
            ]
            explanation = (
                f"Some traffic to {domain} used QUIC, a modern protocol built on UDP. "
                f"Unlike TCP, QUIC was designed to be faster — it combines the TLS handshake and connection "
                f"setup into a single step (vs. 2-3 round trips for TCP+TLS). It also handles packet loss more "
                f"gracefully: in TCP a single lost packet stalls everything; QUIC's multiplexed streams let "
                f"other streams continue unaffected. You'll see this as UDP port 443."
            )
            label = 'UDP (QUIC/HTTP3)'
        else:
            sequence = [
                f"UDP datagram sent toward {domain} — no handshake, no delivery confirmation",
                "Server receives and processes (or silently discards if unavailable)",
                "Any response is sent back as a separate independent datagram"
            ]
            explanation = (
                f"Some traffic to {domain} used UDP — a fire-and-forget protocol with no guaranteed delivery. "
                f"This is useful for real-time content (video, voice, games) where a slightly lost packet is "
                f"better than a delayed one. Ports seen: {', '.join(str(p) for p in sorted(ports_used)[:8])}."
            )
            label = 'UDP'

        flows[label] = {
            'sequence': sequence,
            'explanation': explanation,
            'packet_count': len(proto_packets['UDP'])
        }

    # ── ICMP ──────────────────────────────────────────────────────────────────
    if proto_packets['ICMP']:
        flows['ICMP'] = {
            'sequence': [
                f"Your computer sends an ICMP Echo Request (ping) toward {domain}'s IP address",
                f"{domain}'s server replies with an Echo Reply",
                "Round-trip time measured — used for connectivity and latency testing"
            ],
            'explanation': (
                f"ICMP packets toward {domain} are diagnostic — they're what the \"ping\" command uses. "
                f"They don't carry webpage content; they test whether the server is reachable and measure "
                f"latency. If a router can't forward the packet, it sends back ICMP \"Destination Unreachable\". "
                f"Traceroute works by sending packets with TTL=1,2,3... watching which routers respond."
            ),
            'packet_count': len(proto_packets['ICMP'])
        }

    return flows


# ═══════════════════════════════════════════════════════════════════════════════
# MAIN PARSER
# ═══════════════════════════════════════════════════════════════════════════════

def parse_pcap(filepath):
    try:
        packets = rdpcap(filepath)
    except Exception as e:
        raise RuntimeError(f"Failed to read PCAP: {str(e)}")

    # ── Pass 1: Build DNS → IP map, skipping local/garbage domains ───────────
    ip_to_fqdn      = {}                  # IP  → best FQDN
    domain_dns_pkts = defaultdict(list)   # fqdn → [pkt indices]

    for i, pkt in enumerate(packets):
        if not pkt.haslayer(DNS) or pkt[DNS].qr != 1:
            continue
        try:
            dns   = pkt[DNS]
            qname = dns.qd.qname.decode('utf-8', errors='ignore').rstrip('.').lower() if dns.qd else None
            if not qname or is_local_or_garbage(qname):
                continue
            domain_dns_pkts[qname].append(i + 1)
            if dns.ancount > 0:
                an = dns.an
                while an:
                    if an.type in [1, 28]:
                        ip_str = str(an.rdata)
                        if ip_str not in ip_to_fqdn or (
                            is_user_facing(qname) and not is_user_facing(ip_to_fqdn[ip_str])
                        ):
                            ip_to_fqdn[ip_str] = qname
                    an = an.payload if an.payload else None
        except Exception:
            pass

    # ── Pass 2: Assign each packet to a FQDN via SNI / HTTP Host / DNS map ───
    pkt_to_fqdn      = {}
    ip_explicit_fqdn = dict(ip_to_fqdn)

    for i, pkt in enumerate(packets):
        idx = i + 1
        src_ip, dst_ip = None, None
        if pkt.haslayer(IP):
            src_ip, dst_ip = pkt[IP].src, pkt[IP].dst
        elif pkt.haslayer(IPv6):
            src_ip, dst_ip = pkt[IPv6].src, pkt[IPv6].dst

        explicit = None
        if pkt.haslayer(TCP) and pkt.haslayer('Raw'):
            raw = bytes(pkt['Raw'])
            sni = extract_sni(raw)
            if sni:
                s = sni.lower().rstrip('.')
                if not is_local_or_garbage(s):
                    explicit = s
            if not explicit:
                try:
                    text = raw.decode('utf-8', errors='ignore')
                    if text.startswith(('GET ', 'POST ', 'PUT ', 'HEAD ', 'HTTP/')):
                        for line in text.split('\r\n'):
                            if line.lower().startswith('host:'):
                                h = line.split(':', 1)[1].strip().lower()
                                if h and not is_local_or_garbage(h):
                                    explicit = h
                                break
                except Exception:
                    pass

        if explicit:
            if dst_ip: ip_explicit_fqdn[dst_ip] = explicit
            if src_ip: ip_explicit_fqdn[src_ip] = explicit
            pkt_to_fqdn[idx] = explicit
        elif dst_ip and dst_ip in ip_explicit_fqdn:
            pkt_to_fqdn[idx] = ip_explicit_fqdn[dst_ip]
        elif src_ip and src_ip in ip_explicit_fqdn:
            pkt_to_fqdn[idx] = ip_explicit_fqdn[src_ip]
        elif pkt.haslayer(DNS):
            try:
                if pkt[DNS].qd:
                    q = pkt[DNS].qd.qname.decode('utf-8', errors='ignore').rstrip('.').lower()
                    if not is_local_or_garbage(q):
                        pkt_to_fqdn[idx] = q
            except Exception:
                pass
        # else → unassigned background noise

    # ── Pass 3: Bucket packets by apex, separating user vs infra ─────────────
    user_apex_pkts = defaultdict(list)   # apex → [indices]
    infra_fqdn_pkts = defaultdict(list)  # fqdn → [indices]

    for idx, fqdn in pkt_to_fqdn.items():
        if is_local_or_garbage(fqdn):
            continue  # skip entirely
        apex = get_apex_domain(fqdn)
        if is_infra_domain(fqdn):
            infra_fqdn_pkts[fqdn].append(idx)
        else:
            user_apex_pkts[apex].append(idx)

    # ── Pass 4: Temporally link infra domains to the right user session ───────
    user_apex_times = {}
    for apex, indices in user_apex_pkts.items():
        times = [float(packets[i-1].time) for i in indices]
        user_apex_times[apex] = (min(times), max(times))

    def find_best_user_apex(infra_indices):
        if not infra_indices:
            return None
        i_times = [float(packets[i-1].time) for i in infra_indices]
        i_min, i_max = min(i_times), max(i_times)
        best_apex, best_score = None, -1
        for apex, (t_min, t_max) in user_apex_times.items():
            # Score = temporal overlap + proximity bonus
            overlap = max(0, min(i_max, t_max) - max(i_min, t_min))
            proximity = 1.0 / (1.0 + min(abs(i_min - t_min), abs(i_min - t_max),
                                          abs(i_max - t_min), abs(i_max - t_max)) + 0.001)
            score = overlap * 10 + proximity
            if score > best_score:
                best_score = score
                best_apex  = apex
        return best_apex

    infra_to_user_apex = {}
    for fqdn, idxs in infra_fqdn_pkts.items():
        infra_to_user_apex[fqdn] = find_best_user_apex(idxs)

    # ── Pass 5: Build session objects with ghost detection ────────────────────
    all_packets_info = [parse_packet_details(p, i+1) for i, p in enumerate(packets)]

    visited_websites = []
    for apex, indices in user_apex_pkts.items():
        if not indices:
            continue
        sorted_indices = sorted(set(indices))
        first_ts  = float(packets[sorted_indices[0]-1].time)
        time_str  = datetime.fromtimestamp(first_ts).strftime('%H:%M:%S')

        is_ghost, ghost_reason = classify_session_reality(sorted_indices, packets)

        linked_infra = sorted([f for f, ua in infra_to_user_apex.items() if ua == apex])

        dns_idxs = list(domain_dns_pkts.get(apex, []))
        for sub in linked_infra:
            dns_idxs += domain_dns_pkts.get(sub, [])

        protocol_flows = generate_protocol_flows(sorted_indices, packets, apex, dns_idxs)

        visited_websites.append({
            'domain':       apex,
            'time':         time_str,
            'timestamp':    first_ts,
            'protocols':    protocol_flows,
            'interconnected': linked_infra,
            'packet_indices': sorted_indices,
            'is_ghost':     is_ghost,
            'ghost_reason': ghost_reason,
        })

    visited_websites.sort(key=lambda x: x['timestamp'])

    return {
        'stats': {
            'total_packets':    len(packets),
            'total_bytes':      sum(len(p) for p in packets),
            'user_sites':       sum(1 for s in visited_websites if not s['is_ghost']),
            'ghost_sites':      sum(1 for s in visited_websites if s['is_ghost']),
        },
        'websites':  visited_websites,
        'packets':   all_packets_info,
    }
