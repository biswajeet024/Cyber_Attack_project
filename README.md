import subprocess, sys

packages = [
    'pandas', 'numpy', 'plotly', 'dash', 'dash-bootstrap-components',
    'requests', 'fpdf2', 'python-nmap', 'ipywidgets', 'jupyter-dash'
]

for pkg in packages:
    subprocess.check_call([sys.executable, '-m', 'pip', 'install', pkg, '-q'])

print('All packages installed successfully!')
import pandas as pd
import numpy as np
import json, datetime, random, time, os, socket
import requests
import plotly.express as px
import plotly.graph_objects as go
from plotly.subplots import make_subplots
from fpdf import FPDF
from IPython.display import display, HTML, clear_output
import ipywidgets as widgets
import warnings
warnings.filterwarnings('ignore')

# ── API Keys (replace with your own for live data) ──────────
CONFIG = {
    'VIRUSTOTAL_API_KEY' : 'YOUR_VT_KEY_HERE',      # https://virustotal.com
    'SHODAN_API_KEY'     : 'YOUR_SHODAN_KEY_HERE',  # https://shodan.io
    'USE_MOCK_DATA'      : True   # Set False to use real APIs
}

print('Configuration loaded.')
print(f"   Mode: {'🎭 MOCK / Demo Data' if CONFIG['USE_MOCK_DATA'] else '🌐 LIVE API Mode'}")
class VulnerabilityScanner:
    """Simulates port/service scanning (uses nmap if installed, else mock)."""

    COMMON_PORTS = {
        21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP',
        53: 'DNS', 80: 'HTTP', 110: 'POP3', 143: 'IMAP',
        443: 'HTTPS', 445: 'SMB', 3306: 'MySQL',
        3389: 'RDP', 5432: 'PostgreSQL', 6379: 'Redis',
        8080: 'HTTP-Alt', 27017: 'MongoDB'
    }

    VULN_DB = [
        {'cve': 'CVE-2023-44487', 'service': 'HTTP', 'description': 'HTTP/2 Rapid Reset DDoS',         'cvss': 7.5, 'severity': 'High'},
        {'cve': 'CVE-2023-23397', 'service': 'SMTP', 'description': 'Outlook NTLM Hash Leak',         'cvss': 9.8, 'severity': 'Critical'},
        {'cve': 'CVE-2022-30190', 'service': 'SMB',  'description': 'Follina MSDT RCE',               'cvss': 7.8, 'severity': 'High'},
        {'cve': 'CVE-2021-44228', 'service': 'HTTP', 'description': 'Log4Shell RCE',                  'cvss': 10.0,'severity': 'Critical'},
        {'cve': 'CVE-2022-1388',  'service': 'HTTP', 'description': 'F5 BIG-IP Auth Bypass',          'cvss': 9.8, 'severity': 'Critical'},
        {'cve': 'CVE-2023-20198', 'service': 'HTTP', 'description': 'Cisco IOS XE Privilege Escalation','cvss': 10.0,'severity': 'Critical'},
        {'cve': 'CVE-2021-21985', 'service': 'HTTPS','description': 'VMware vCenter RCE',             'cvss': 9.8, 'severity': 'Critical'},
        {'cve': 'CVE-2020-1472',  'service': 'SMB',  'description': 'Zerologon Netlogon Bypass',      'cvss': 10.0,'severity': 'Critical'},
        {'cve': 'CVE-2023-3519',  'service': 'HTTPS','description': 'Citrix NetScaler RCE',           'cvss': 9.8, 'severity': 'Critical'},
        {'cve': 'CVE-2022-27510', 'service': 'SSH',  'description': 'Citrix ADC Auth Bypass',         'cvss': 9.8, 'severity': 'Critical'},
        {'cve': 'CVE-2020-0796',  'service': 'SMB',  'description': 'SMBGhost Remote Code Execution', 'cvss': 10.0,'severity': 'Critical'},
        {'cve': 'CVE-2021-26084', 'service': 'HTTP', 'description': 'Confluence Server OGNL Injection','cvss': 9.8,'severity': 'Critical'},
        {'cve': 'CVE-2022-22965', 'service': 'HTTP', 'description': 'Spring4Shell RCE',               'cvss': 9.8, 'severity': 'Critical'},
        {'cve': 'CVE-2023-34362', 'service': 'MySQL','description': 'MOVEit Transfer SQL Injection',  'cvss': 9.8, 'severity': 'Critical'},
        {'cve': 'CVE-2021-34527', 'service': 'SMB',  'description': 'PrintNightmare RCE',             'cvss': 8.8, 'severity': 'High'},
        {'cve': 'CVE-2022-26134', 'service': 'HTTP', 'description': 'Atlassian Confluence RCE',       'cvss': 9.8, 'severity': 'Critical'},
        {'cve': 'CVE-2019-0708',  'service': 'RDP',  'description': 'BlueKeep RDP RCE',               'cvss': 9.8, 'severity': 'Critical'},
        {'cve': 'CVE-2021-27101', 'service': 'FTP',  'description': 'Accellion FTA SQL Injection',    'cvss': 9.8, 'severity': 'Critical'},
        {'cve': 'CVE-2022-29464', 'service': 'HTTPS','description': 'WSO2 File Upload RCE',           'cvss': 9.8, 'severity': 'Critical'},
        {'cve': 'CVE-2023-27350', 'service': 'HTTP', 'description': 'PaperCut MF/NG Auth Bypass',     'cvss': 9.8, 'severity': 'Critical'},
    ]

    def scan_target(self, target: str, use_mock: bool = True) -> pd.DataFrame:
        """Scan a target IP or hostname. Returns DataFrame of open ports + vulns."""
        print(f'Scanning target: {target} ...')
        time.sleep(0.8)  # simulate scan delay

        if use_mock:
            return self._mock_scan(target)
        else:
            return self._nmap_scan(target)

    def _mock_scan(self, target: str) -> pd.DataFrame:
        random.seed(hash(target) % 9999)
        open_ports = random.sample(list(self.COMMON_PORTS.keys()), k=random.randint(4, 9))
        rows = []
        for port in open_ports:
            service = self.COMMON_PORTS[port]
            vulns = [v for v in self.VULN_DB if v['service'] == service]
            if vulns and random.random() > 0.4:
                v = random.choice(vulns)
                rows.append({
                    'Target': target, 'Port': port, 'Service': service,
                    'State': 'open', 'CVE': v['cve'],
                    'Description': v['description'],
                    'CVSS': v['cvss'], 'Severity': v['severity'],
                    'Scan_Time': datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                })
            else:
                rows.append({
                    'Target': target, 'Port': port, 'Service': service,
                    'State': 'open', 'CVE': 'None',
                    'Description': 'No known vulnerability detected',
                    'CVSS': 0.0, 'Severity': 'None',
                    'Scan_Time': datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                })
        df = pd.DataFrame(rows)
        print(f'  Found {len(open_ports)} open ports, {len(df[df["CVE"]!="None"])} vulnerabilities.')
        return df

    def _nmap_scan(self, target: str) -> pd.DataFrame:
        try:
            import nmap
            nm = nmap.PortScanner()
            nm.scan(target, '1-1024', '-sV')
            rows = []
            for host in nm.all_hosts():
                for proto in nm[host].all_protocols():
                    for port in nm[host][proto].keys():
                        state = nm[host][proto][port]['state']
                        name  = nm[host][proto][port]['name']
                        rows.append({'Target': host, 'Port': port, 'Service': name,
                                     'State': state, 'CVE': 'N/A',
                                     'Description': 'Live scan – cross-reference NVD',
                                     'CVSS': 0.0, 'Severity': 'Unknown',
                                     'Scan_Time': datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')})
            return pd.DataFrame(rows)
        except Exception as e:
            print(f'   nmap error: {e}. Falling back to mock.')
            return self._mock_scan(target)


scanner = VulnerabilityScanner()
targets = ['192.168.1.10', '192.168.1.20', '10.0.0.5', '172.16.0.1']

all_scans = pd.concat(
    [scanner.scan_target(t, use_mock=CONFIG['USE_MOCK_DATA']) for t in targets],
    ignore_index=True
)

print(f'\n📋 Total scan records: {len(all_scans)}')
display(all_scans.head(10).style.background_gradient(subset=['CVSS'], cmap='YlOrRd'))
class ThreatIntelligence:
    """Integrates with VirusTotal, Shodan, and AbuseIPDB (or mock)."""

    THREAT_ACTORS = [
        'APT28 (Fancy Bear)', 'APT29 (Cozy Bear)', 'Lazarus Group',
        'REvil', 'BlackCat/ALPHV', 'Cl0p', 'LockBit 3.0', 'Sandworm',
        'Scattered Spider', 'Volt Typhoon'
    ]

    THREAT_CATEGORIES = [
        'Ransomware C2', 'Phishing Host', 'Botnet Node',
        'Exploit Kit', 'Malware Distribution', 'Data Exfil Endpoint'
    ]

    def __init__(self, config: dict):
        self.config = config

    def check_ip(self, ip: str) -> dict:
        if self.config['USE_MOCK_DATA']:
            return self._mock_ip_report(ip)
        return self._vt_ip_report(ip)

    def _mock_ip_report(self, ip: str) -> dict:
        random.seed(hash(ip) % 9999)
        malicious = random.random() > 0.55
        return {
            'ip'             : ip,
            'malicious'      : malicious,
            'malicious_votes': random.randint(1, 25) if malicious else 0,
            'country'        : random.choice(['RU','CN','KP','IR','US','DE','NL','BR']),
            'asn'            : f'AS{random.randint(10000,65000)}',
            'threat_actor'   : random.choice(self.THREAT_ACTORS) if malicious else 'Unknown',
            'category'       : random.choice(self.THREAT_CATEGORIES) if malicious else 'Clean',
            'last_seen'      : (datetime.datetime.now() -
                                datetime.timedelta(days=random.randint(0, 60))
                               ).strftime('%Y-%m-%d'),
            'abuse_score'    : random.randint(40, 100) if malicious else random.randint(0, 10),
            'source'         : 'Mock / Demo'
        }

    def _vt_ip_report(self, ip: str) -> dict:
        url = f'https://www.virustotal.com/api/v3/ip_addresses/{ip}'
        headers = {'x-apikey': self.config['VIRUSTOTAL_API_KEY']}
        try:
            r = requests.get(url, headers=headers, timeout=10)
            data = r.json()['data']['attributes']
            stats = data.get('last_analysis_stats', {})
            return {
                'ip'             : ip,
                'malicious'      : stats.get('malicious', 0) > 0,
                'malicious_votes': stats.get('malicious', 0),
                'country'        : data.get('country', 'N/A'),
                'asn'            : data.get('asn', 'N/A'),
                'threat_actor'   : 'See VT Report',
                'category'       : 'See VT Report',
                'last_seen'      : data.get('last_modification_date', 'N/A'),
                'abuse_score'    : 0,
                'source'         : 'VirusTotal'
            }
        except Exception as e:
            print(f'VT API error: {e}'); return self._mock_ip_report(ip)

    def enrich_scan_results(self, scan_df: pd.DataFrame) -> pd.DataFrame:
        """Enrich all scanned IPs with threat intel."""
        print('🌐 Enriching scan results with threat intelligence...')
        unique_ips = scan_df['Target'].unique()
        intel_rows = []
        for ip in unique_ips:
            report = self.check_ip(ip)
            intel_rows.append(report)
            print(f'   [{"🔴 THREAT" if report["malicious"] else "🟢 Clean  "}] {ip}')
        return pd.DataFrame(intel_rows)


ti = ThreatIntelligence(CONFIG)
intel_df = ti.enrich_scan_results(all_scans)

print('\n📋 Threat Intelligence Summary:')
display(intel_df.style.apply(
    lambda row: ['background-color: #ffe0e0' if row['malicious'] else '' for _ in row],
    axis=1
))
class RiskScorer:
    """Computes composite risk scores using CVSS + threat intel + exposure."""

    SEV_WEIGHT  = {'Critical': 1.0, 'High': 0.75, 'Medium': 0.5, 'Low': 0.25, 'None': 0.0}
    COUNTRY_RISK = {'RU':1.3,'CN':1.2,'KP':1.4,'IR':1.3,'US':1.0,'DE':0.9,'NL':0.9,'BR':1.0}

    def compute_host_risk(self, ip: str, scan_df: pd.DataFrame, intel_df: pd.DataFrame) -> dict:
        host_vulns = scan_df[scan_df['Target'] == ip]
        host_intel = intel_df[intel_df['ip'] == ip].iloc[0] if ip in intel_df['ip'].values else None

        
        cvss_scores = host_vulns['CVSS'].values
        vuln_score  = min(40, sum(cvss_scores) * 2) if len(cvss_scores) > 0 else 0

        
        sev_counts = host_vulns['Severity'].value_counts().to_dict()
        sev_score  = sum(self.SEV_WEIGHT.get(s, 0) * c * 3
                         for s, c in sev_counts.items())
        sev_score  = min(30, sev_score)


        ti_score = 0
        if host_intel is not None:
            ti_score  = host_intel['malicious_votes'] * 1.2
            ti_score += host_intel['abuse_score'] * 0.15
            country   = host_intel['country']
            ti_score *= self.COUNTRY_RISK.get(country, 1.0)
        ti_score = min(30, ti_score)

        total = round(min(100, vuln_score + sev_score + ti_score), 1)

        if   total >= 80: risk_level = 'Critical'
        elif total >= 60: risk_level = 'High'
        elif total >= 40: risk_level = 'Medium'
        elif total >= 20: risk_level = 'Low'
        else:             risk_level = 'Minimal'

        return {
            'IP'          : ip,
            'Vuln_Score'  : round(vuln_score, 1),
            'Sev_Score'   : round(sev_score,  1),
            'TI_Score'    : round(ti_score,   1),
            'Total_Risk'  : total,
            'Risk_Level'  : risk_level,
            'Open_Ports'  : len(host_vulns),
            'Critical_CVEs': len(host_vulns[host_vulns['Severity']=='Critical']),
            'Threat_Actor': host_intel['threat_actor'] if host_intel is not None else 'Unknown',
            'Country'     : host_intel['country'] if host_intel is not None else 'N/A',
        }

    def score_all(self, scan_df, intel_df) -> pd.DataFrame:
        results = [self.compute_host_risk(ip, scan_df, intel_df)
                   for ip in scan_df['Target'].unique()]
        return pd.DataFrame(results).sort_values('Total_Risk', ascending=False)


scorer   = RiskScorer()
risk_df  = scorer.score_all(all_scans, intel_df)

color_map = {'Critical':'#d32f2f','High':'#f57c00','Medium':'#fbc02d',
             'Low':'#388e3c','Minimal':'#1565c0'}

print('🎯 Risk Scores by Host:')
display(
    risk_df.style
    .background_gradient(subset=['Total_Risk'], cmap='RdYlGn_r')
    .bar(subset=['Vuln_Score','Sev_Score','TI_Score'], color='#5fba7d')
    .format({'Total_Risk':'{:.1f}','Vuln_Score':'{:.1f}',
             'Sev_Score':'{:.1f}','TI_Score':'{:.1f}'})
)
def generate_trend_data(days=30) -> pd.DataFrame:
    """Simulates 30 days of daily vulnerability & risk trends."""
    base = datetime.date.today() - datetime.timedelta(days=days)
    rows = []
    total_critical = 12
    for i in range(days):
        d = base + datetime.timedelta(days=i)
        # simulate remediation + new findings
        total_critical = max(0, total_critical + random.randint(-2, 3))
        rows.append({
            'Date'           : d.strftime('%Y-%m-%d'),
            'Critical_Vulns' : total_critical,
            'High_Vulns'     : max(0, random.randint(5, 20)),
            'Medium_Vulns'   : max(0, random.randint(10, 35)),
            'New_Threats'    : random.randint(0, 8),
            'Avg_Risk_Score' : round(random.uniform(45, 85), 1),
            'Patched_Today'  : random.randint(0, 5),
        })
    return pd.DataFrame(rows)

trend_df = generate_trend_data(30)
print('📈 30-day trend data generated.')
display(trend_df.tail())
COLORS = {
    'Critical':'#d32f2f','High':'#f57c00',
    'Medium':'#fbc02d','Low':'#388e3c','Minimal':'#1976d2'
}
BG    = '#0d1117'
PAPER = '#161b22'
TEXT  = '#c9d1d9'
GRID  = '#30363d'

layout_defaults = dict(
    plot_bgcolor=BG, paper_bgcolor=PAPER,
    font=dict(color=TEXT, family='Segoe UI, Arial'),
    margin=dict(l=40, r=20, t=50, b=40)
)

fig1 = go.Figure()
for _, row in risk_df.iterrows():
    fig1.add_trace(go.Indicator(
        mode='gauge+number+delta',
        value=row['Total_Risk'],
        title={'text': row['IP'], 'font': {'size': 13}},
        gauge={
            'axis': {'range': [0, 100], 'tickcolor': TEXT},
            'bar':  {'color': COLORS.get(row['Risk_Level'], '#888')},
            'steps': [
                {'range': [0,  20], 'color': '#1565c020'},
                {'range': [20, 40], 'color': '#38a16920'},
                {'range': [40, 60], 'color': '#fbc02d20'},
                {'range': [60, 80], 'color': '#f57c0020'},
                {'range': [80,100], 'color': '#d32f2f20'},
            ],
            'threshold': {'line':{'color':'white','width':3}, 'value': row['Total_Risk']}
        },
        delta={'reference': 50, 'increasing': {'color': '#d32f2f'},
               'decreasing': {'color': '#388e3c'}}
    ))

cols = len(risk_df)
fig1.update_layout(
    title='🎯 Host Risk Score Gauges',
    grid={'rows': 1, 'columns': cols, 'pattern': 'independent'},
    height=250, **layout_defaults
)
fig1.show()

# ── Chart 2 – Vulnerability Severity Distribution ────────────
sev_counts = all_scans['Severity'].value_counts().reset_index()
sev_counts.columns = ['Severity', 'Count']

fig2 = px.pie(
    sev_counts, names='Severity', values='Count',
    title=' Vulnerability Severity Distribution',
    color='Severity',
    color_discrete_map=COLORS,
    hole=0.45
)
fig2.update_layout(height=380, **layout_defaults)
fig2.show()


fig3 = go.Figure()
fig3.add_trace(go.Scatter(
    x=trend_df['Date'], y=trend_df['Critical_Vulns'],
    mode='lines+markers', name='Critical', line=dict(color='#d32f2f', width=2)
))
fig3.add_trace(go.Scatter(
    x=trend_df['Date'], y=trend_df['High_Vulns'],
    mode='lines+markers', name='High', line=dict(color='#f57c00', width=2)
))
fig3.add_trace(go.Scatter(
    x=trend_df['Date'], y=trend_df['Avg_Risk_Score'],
    mode='lines', name='Avg Risk Score', line=dict(color='#58a6ff', width=2, dash='dot'),
    yaxis='y2'
))
fig3.update_layout(
    title='📈 30-Day Vulnerability & Risk Trend',
    yaxis=dict(title='Vulnerability Count', gridcolor=GRID),
    yaxis2=dict(title='Risk Score', overlaying='y', side='right',
                gridcolor=GRID, range=[0, 100]),
    xaxis=dict(gridcolor=GRID),
    height=380, **layout_defaults
)
fig3.show()


heatmap_data = all_scans[all_scans['CVE'] != 'None'].copy()
pivot = pd.crosstab(heatmap_data['Target'], heatmap_data['Severity'])
for col in ['Critical','High','Medium','Low']:
    if col not in pivot.columns:
        pivot[col] = 0
pivot = pivot[['Critical','High','Medium','Low']]

fig4 = go.Figure(go.Heatmap(
    z=pivot.values, x=pivot.columns, y=pivot.index,
    colorscale='YlOrRd', showscale=True,
    text=pivot.values, texttemplate='%{text}'
))
fig4.update_layout(
    title='🗺️ Vulnerability Heatmap — Host × Severity',
    xaxis_title='Severity', yaxis_title='Host IP',
    height=300, **layout_defaults
)
fig4.show()


actor_counts = intel_df[intel_df['malicious']]['threat_actor'].value_counts().reset_index()
actor_counts.columns = ['Actor', 'Count']

fig5 = px.bar(
    actor_counts, x='Count', y='Actor', orientation='h',
    title='🕵️ Active Threat Actors Detected',
    color='Count', color_continuous_scale='Reds'
)
fig5.update_layout(height=320, yaxis=dict(autorange='reversed'), **layout_defaults)
fig5.show()


port_counts = all_scans.groupby(['Service','Severity']).size().reset_index(name='Count')
fig6 = px.scatter(
    port_counts, x='Service', y='Count', size='Count',
    color='Severity', color_discrete_map=COLORS,
    title='🔌 Exposed Services & Vulnerability Density',
    size_max=50
)
fig6.update_layout(height=360, xaxis=dict(gridcolor=GRID), yaxis=dict(gridcolor=GRID),
                   **layout_defaults)
fig6.show()

print(' All charts rendered.')
