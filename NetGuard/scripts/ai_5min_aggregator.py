#!/usr/bin/env python3
"""
NetGuard Pro - 5-Minute AI Data Aggregator
Collects data from all 10 network monitoring tools every 5 minutes
Sends comprehensive data to AI for analysis and threat detection
"""

import os
import sys
import json
import sqlite3
import logging
import time
from datetime import datetime, timedelta
import requests

# Configuration
DB_PATH = "/home/netguard/NetGuard/network.db"
CONFIG_PATH = "/home/netguard/NetGuard/config/ai_config.json"
LOG_FILE = "/home/netguard/NetGuard/logs/system/ai-5min-aggregator.log"
AI_RESULTS_DB = "/home/netguard/NetGuard/network.db"

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler(LOG_FILE),
        logging.StreamHandler()
    ]
)

def load_config():
    """Load AI configuration"""
    try:
        with open(CONFIG_PATH, 'r') as f:
            return json.load(f)
    except Exception as e:
        logging.error(f"Error loading config: {e}")
        return None

def get_latest_table(conn, prefix):
    """Get the most recent table for a given prefix (excluding templates)"""
    cursor = conn.cursor()
    cursor.execute(f"""
        SELECT name FROM sqlite_master 
        WHERE type='table' 
        AND name LIKE '{prefix}_%' 
        AND name NOT LIKE '%_template'
        ORDER BY name DESC LIMIT 1
    """)
    result = cursor.fetchone()
    return result[0] if result else None

def aggregate_data_last_5min():
    """Aggregate data from all tools from the last 5 minutes"""
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        
        data = {
            'timestamp': datetime.now().isoformat(),
            'collection_period': '5 minutes',
            'tools': {}
        }
        
        # 1. P0F - OS Fingerprinting
        table = get_latest_table(conn, 'p0f')
        unique_devices = set()
        os_distribution = {}
        if table:
            cursor = conn.cursor()
            cursor.execute(f"SELECT * FROM {table} ORDER BY created_at DESC LIMIT 50")
            rows = cursor.fetchall()
            
            for row in rows:
                row_dict = dict(row)
                src_ip = row_dict.get('src_ip')
                dest_ip = row_dict.get('dest_ip')
                os_name = row_dict.get('os_name')
                
                # Collect unique IPs
                if src_ip:
                    unique_devices.add(src_ip)
                if dest_ip:
                    unique_devices.add(dest_ip)
                
                # Count OS distribution
                if os_name and os_name != '':
                    os_distribution[os_name] = os_distribution.get(os_name, 0) + 1
            
            data['tools']['p0f'] = {
                'total_fingerprints': len(rows),
                'os_detected': [dict(row) for row in rows[:10]],
                'unique_ips': len(unique_devices),
                'os_distribution': os_distribution
            }
        
        # 2. TSHARK - Packet Capture
        table = get_latest_table(conn, 'tshark')
        if table:
            cursor = conn.cursor()
            cursor.execute(f"SELECT * FROM {table} ORDER BY timestamp DESC LIMIT 100")
            rows = cursor.fetchall()
            protocols = {}
            for row in rows:
                row_dict = dict(row)
                proto = row_dict.get('protocol', 'Unknown')
                protocols[proto] = protocols.get(proto, 0) + 1
                
                # Add unique IPs to device list
                src_ip = row_dict.get('src_ip')
                dest_ip = row_dict.get('dest_ip')
                if src_ip and not src_ip.startswith('127.') and src_ip != '::1':
                    unique_devices.add(src_ip)
                if dest_ip and not dest_ip.startswith('127.') and dest_ip != '::1':
                    unique_devices.add(dest_ip)
            
            data['tools']['tshark'] = {
                'total_packets': len(rows),
                'protocol_distribution': protocols,
                'sample_packets': [dict(row) for row in rows[:5]]
            }
        
        # 3. NGREP - Content Inspection
        table = get_latest_table(conn, 'ngrep')
        if table:
            cursor = conn.cursor()
            cursor.execute(f"SELECT * FROM {table} ORDER BY created_at DESC LIMIT 100")
            rows = cursor.fetchall()
            data['tools']['ngrep'] = {
                'total_matches': len(rows),
                'tcp_connections': [dict(row) for row in rows[:10]]
            }
        
        # 4. HTTPRY - HTTP Logging
        table = get_latest_table(conn, 'httpry')
        if table:
            cursor = conn.cursor()
            cursor.execute(f"SELECT * FROM {table} ORDER BY created_at DESC LIMIT 100")
            rows = cursor.fetchall()
            methods = {}
            hosts = {}
            for row in rows:
                method = dict(row).get('method', 'Unknown')
                host = dict(row).get('host', 'Unknown')
                methods[method] = methods.get(method, 0) + 1
                hosts[host] = hosts.get(host, 0) + 1
            data['tools']['httpry'] = {
                'total_requests': len(rows),
                'http_methods': methods,
                'top_hosts': dict(sorted(hosts.items(), key=lambda x: x[1], reverse=True)[:10]),
                'sample_requests': [dict(row) for row in rows[:5]]
            }
        
        # 5. TCPDUMP - Professional Packet Capture
        table = get_latest_table(conn, 'tcpdump')
        if table:
            cursor = conn.cursor()
            cursor.execute(f"SELECT * FROM {table} ORDER BY timestamp DESC LIMIT 200")
            rows = cursor.fetchall()
            
            # Collect unique devices from tcpdump
            for row in rows:
                row_dict = dict(row)
                src_ip = row_dict.get('src_ip')
                dest_ip = row_dict.get('dest_ip')
                if src_ip and not src_ip.startswith('127.') and src_ip != '::1':
                    unique_devices.add(src_ip)
                if dest_ip and not dest_ip.startswith('127.') and dest_ip != '::1':
                    unique_devices.add(dest_ip)
            
            data['tools']['tcpdump'] = {
                'total_packets': len(rows),
                'sample_packets': [dict(row) for row in rows[:10]]
            }
        
        # 6. ARGUS - Flow Analysis
        table = get_latest_table(conn, 'argus')
        if table:
            cursor = conn.cursor()
            cursor.execute(f"SELECT * FROM {table} ORDER BY created_at DESC LIMIT 100")
            rows = cursor.fetchall()
            data['tools']['argus'] = {
                'total_flows': len(rows),
                'flows': [dict(row) for row in rows[:10]]
            }
        
        # 7. NETSNIFF - Network Sniffing
        table = get_latest_table(conn, 'netsniff')
        if table:
            cursor = conn.cursor()
            cursor.execute(f"SELECT * FROM {table} ORDER BY created_at DESC LIMIT 100")
            rows = cursor.fetchall()
            data['tools']['netsniff'] = {
                'total_packets': len(rows),
                'sample_packets': [dict(row) for row in rows[:10]]
            }
        
        # 8. IFTOP - Bandwidth Monitoring
        table = get_latest_table(conn, 'iftop')
        if table:
            cursor = conn.cursor()
            cursor.execute(f"SELECT * FROM {table} ORDER BY created_at DESC LIMIT 50")
            rows = cursor.fetchall()
            data['tools']['iftop'] = {
                'total_connections': len(rows),
                'top_connections': [dict(row) for row in rows[:10]]
            }
        
        # 9. NETHOGS - Process Bandwidth
        table = get_latest_table(conn, 'nethogs')
        if table:
            cursor = conn.cursor()
            cursor.execute(f"SELECT * FROM {table} ORDER BY created_at DESC LIMIT 100")
            rows = cursor.fetchall()
            data['tools']['nethogs'] = {
                'total_processes': len(rows),
                'top_bandwidth_users': [dict(row) for row in rows[:10]]
            }
        
        # 10. SURICATA - IDS/IPS
        # Get alerts (filter out false positives like "Ethertype unknown")
        table = get_latest_table(conn, 'suricata_alerts')
        if table:
            cursor = conn.cursor()
            try:
                # First check what columns exist in the table
                cursor.execute(f"PRAGMA table_info({table})")
                columns = [row[1] for row in cursor.fetchall()]
                
                # Build query based on available columns
                if 'signature' in columns:
                    # Exclude common false positives: Ethertype unknown, IPv4/IPv6 checksum errors, etc.
                    cursor.execute(f"""
                        SELECT * FROM {table} 
                        WHERE signature NOT LIKE '%Ethertype unknown%'
                        AND signature NOT LIKE '%IPv4 checksum%'
                        AND signature NOT LIKE '%IPv6 checksum%'
                        ORDER BY timestamp DESC 
                        LIMIT 50
                    """)
                else:
                    # If no signature column, just get recent alerts
                    cursor.execute(f"""
                        SELECT * FROM {table} 
                        ORDER BY timestamp DESC 
                        LIMIT 50
                    """)
                
                alerts = cursor.fetchall()
                data['tools']['suricata'] = {
                    'total_alerts': len(alerts),
                    'alerts': [dict(row) for row in alerts[:10]]
                }
            except Exception as e:
                logging.error(f"Error querying Suricata alerts table {table}: {e}")
                data['tools']['suricata'] = {'total_alerts': 0, 'alerts': []}
        else:
            data['tools']['suricata'] = {'total_alerts': 0, 'alerts': []}
        
        # Get flows
        table = get_latest_table(conn, 'suricata_flow')
        if table:
            try:
                cursor = conn.cursor()
                cursor.execute(f"SELECT * FROM {table} ORDER BY timestamp DESC LIMIT 50")
                flows = cursor.fetchall()
                data['tools']['suricata']['total_flows'] = len(flows)
                data['tools']['suricata']['flows'] = [dict(row) for row in flows[:5]]
            except Exception as e:
                logging.error(f"Error querying Suricata flows table {table}: {e}")
                data['tools']['suricata']['total_flows'] = 0
                data['tools']['suricata']['flows'] = []
        else:
            data['tools']['suricata']['total_flows'] = 0
            data['tools']['suricata']['flows'] = []
        
        # Get HTTP events
        table = get_latest_table(conn, 'suricata_http')
        if table:
            try:
                cursor = conn.cursor()
                cursor.execute(f"SELECT * FROM {table} ORDER BY timestamp DESC LIMIT 20")
                http_events = cursor.fetchall()
                data['tools']['suricata']['http_events'] = [dict(row) for row in http_events[:5]]
            except Exception as e:
                logging.error(f"Error querying Suricata HTTP table {table}: {e}")
                data['tools']['suricata']['http_events'] = []
        else:
            data['tools']['suricata']['http_events'] = []
        
        # Get DNS events
        table = get_latest_table(conn, 'suricata_dns')
        if table:
            try:
                cursor = conn.cursor()
                cursor.execute(f"SELECT * FROM {table} ORDER BY timestamp DESC LIMIT 20")
                dns_events = cursor.fetchall()
                data['tools']['suricata']['dns_events'] = [dict(row) for row in dns_events[:5]]
            except Exception as e:
                logging.error(f"Error querying Suricata DNS table {table}: {e}")
                data['tools']['suricata']['dns_events'] = []
        else:
            data['tools']['suricata']['dns_events'] = []
        
        # Get TLS events
        table = get_latest_table(conn, 'suricata_tls')
        if table:
            try:
                cursor = conn.cursor()
                cursor.execute(f"SELECT * FROM {table} ORDER BY timestamp DESC LIMIT 20")
                tls_events = cursor.fetchall()
                data['tools']['suricata']['tls_events'] = [dict(row) for row in tls_events[:5]]
            except Exception as e:
                logging.error(f"Error querying Suricata TLS table {table}: {e}")
                data['tools']['suricata']['tls_events'] = []
        else:
            data['tools']['suricata']['tls_events'] = []
        
        # Get REAL device data from device tracker
        cursor.execute("""
            SELECT COUNT(*) as total,
                   COUNT(CASE WHEN device_type='IoT' THEN 1 END) as iot,
                   COUNT(CASE WHEN device_type='Mobile' THEN 1 END) as mobile,
                   COUNT(CASE WHEN device_type='Computer' THEN 1 END) as computer,
                   COUNT(CASE WHEN device_type='Network' THEN 1 END) as network
            FROM devices
        """)
        device_stats = cursor.fetchone()
        
        cursor.execute("""
            SELECT ip_address, hostname, device_type, device_category, vendor
            FROM devices
            ORDER BY last_seen DESC
            LIMIT 20
        """)
        tracked_devices = [dict(row) for row in cursor.fetchall()]
        
        # Add network summary with ACTUAL tracked device count
        data['network_summary'] = {
            'total_tracked_devices': device_stats['total'] if device_stats else 0,
            'iot_devices': device_stats['iot'] if device_stats else 0,
            'mobile_devices': device_stats['mobile'] if device_stats else 0,
            'computers': device_stats['computer'] if device_stats else 0,
            'network_devices': device_stats['network'] if device_stats else 0,
            'tracked_devices': tracked_devices,
            'os_distribution': os_distribution
        }
        
        # Get IoT device information from device tracker
        data['iot_devices'] = {
            'total_iot_devices': 0,
            'device_categories': {},
            'devices': []
        }
        
        try:
            cursor.execute("""
                SELECT ip_address, mac_address, hostname, vendor, 
                       device_category, security_score, last_seen
                FROM devices 
                WHERE device_type = 'IoT' 
                AND last_seen > datetime('now', '-1 hour')
                ORDER BY last_seen DESC
                LIMIT 20
            """)
            
            iot_devices = cursor.fetchall()
            
            if iot_devices:
                device_categories = {}
                devices_list = []
                
                for device in iot_devices:
                    dev_dict = dict(device)
                    devices_list.append(dev_dict)
                    
                    category = dev_dict.get('device_category', 'Unknown')
                    device_categories[category] = device_categories.get(category, 0) + 1
                
                data['iot_devices'] = {
                    'total_iot_devices': len(iot_devices),
                    'device_categories': device_categories,
                    'devices': devices_list
                }
        except Exception as e:
            logging.error(f"Error getting IoT devices: {e}")
        
        # Get IoT security vulnerabilities
        data['iot_security'] = {
            'total_vulnerabilities': 0,
            'by_severity': {},
            'vulnerabilities': []
        }
        
        try:
            cursor.execute("""
                SELECT device_ip, device_type, vulnerability_type, 
                       severity, description, recommendation, detected_at
                FROM iot_vulnerabilities
                WHERE resolved = 0
                ORDER BY 
                    CASE severity
                        WHEN 'CRITICAL' THEN 1
                        WHEN 'HIGH' THEN 2
                        WHEN 'MEDIUM' THEN 3
                        WHEN 'LOW' THEN 4
                        ELSE 5
                    END,
                    detected_at DESC
                LIMIT 10
            """)
            
            vulnerabilities = cursor.fetchall()
            
            if vulnerabilities:
                by_severity = {}
                vuln_list = []
                
                for vuln in vulnerabilities:
                    vuln_dict = dict(vuln)
                    vuln_list.append(vuln_dict)
                    
                    severity = vuln_dict.get('severity', 'UNKNOWN')
                    by_severity[severity] = by_severity.get(severity, 0) + 1
                
                data['iot_security'] = {
                    'total_vulnerabilities': len(vulnerabilities),
                    'by_severity': by_severity,
                    'vulnerabilities': vuln_list
                }
        except Exception as e:
            logging.error(f"Error getting IoT vulnerabilities: {e}")
        
        conn.close()
        return data
        
    except Exception as e:
        logging.error(f"Error aggregating data: {e}")
        return None

def build_ai_prompt(data):
    """Build comprehensive AI analysis prompt"""
    
    prompt = f"""You are a professional network security analyst. Analyze the following 5-minute network monitoring data from 10 different security tools and provide a comprehensive threat assessment.

**IMPORTANT NOTES:**
- This is a HOME NETWORK with active security monitoring tools
- Normal traffic includes: curl, wget, tshark, tcpdump, p0f, ngrep, httpry, netsniff-ng, iftop, nethogs, suricata
- High process counts are EXPECTED due to monitoring tools running
- Local traffic to 192.168.x.x, 127.0.0.1, and ::1 is NORMAL
- Do NOT flag our own monitoring tools as threats
- Focus on EXTERNAL suspicious activity, not internal monitoring

## DATA COLLECTED ({data['timestamp']})

### NETWORK SUMMARY
- Total Tracked Devices: {data['network_summary']['total_tracked_devices']} devices
  - IoT Devices: {data['network_summary']['iot_devices']}
  - Mobile Devices: {data['network_summary']['mobile_devices']}
  - Computers: {data['network_summary']['computers']}
  - Network Equipment: {data['network_summary']['network_devices']}
- Device Details: {json.dumps(data['network_summary']['tracked_devices'], indent=2, default=str)}
- Operating Systems Detected: {json.dumps(data['network_summary']['os_distribution'], indent=2)}

### 1. OS FINGERPRINTING (p0f)
- Total Fingerprints: {data['tools'].get('p0f', {}).get('total_fingerprints', 0)}
- Unique IP Addresses: {data['tools'].get('p0f', {}).get('unique_ips', 0)}
- OS Distribution: {json.dumps(data['tools'].get('p0f', {}).get('os_distribution', {}), indent=2)}

### 2. PACKET CAPTURE (tshark)
- Total Packets: {data['tools'].get('tshark', {}).get('total_packets', 0)}
- Protocol Distribution: {json.dumps(data['tools'].get('tshark', {}).get('protocol_distribution', {}), indent=2)}
- Sample Packets: {json.dumps(data['tools'].get('tshark', {}).get('sample_packets', [])[:3], indent=2, default=str)}

### 3. CONTENT INSPECTION (ngrep)
- Total TCP Matches: {data['tools'].get('ngrep', {}).get('total_matches', 0)}
- Sample Connections: {json.dumps(data['tools'].get('ngrep', {}).get('tcp_connections', [])[:5], indent=2, default=str)}

### 4. HTTP TRAFFIC (httpry)
- Total HTTP Requests: {data['tools'].get('httpry', {}).get('total_requests', 0)}
- HTTP Methods: {json.dumps(data['tools'].get('httpry', {}).get('http_methods', {}), indent=2)}
- Top Hosts: {json.dumps(data['tools'].get('httpry', {}).get('top_hosts', {}), indent=2)}
- Sample Requests: {json.dumps(data['tools'].get('httpry', {}).get('sample_requests', [])[:3], indent=2, default=str)}

### 5. DEEP PACKET ANALYSIS (tcpdump)
- Total Packets: {data['tools'].get('tcpdump', {}).get('total_packets', 0)}
- Sample Packets with Full Details: {json.dumps(data['tools'].get('tcpdump', {}).get('sample_packets', [])[:5], indent=2, default=str)}

### 6. FLOW ANALYSIS (argus)
- Total Network Flows: {data['tools'].get('argus', {}).get('total_flows', 0)}
- Sample Flows: {json.dumps(data['tools'].get('argus', {}).get('flows', [])[:5], indent=2, default=str)}

### 7. NETWORK SNIFFING (netsniff-ng)
- Total Packets: {data['tools'].get('netsniff', {}).get('total_packets', 0)}
- Sample Packets: {json.dumps(data['tools'].get('netsniff', {}).get('sample_packets', [])[:5], indent=2, default=str)}

### 8. BANDWIDTH MONITORING (iftop)
- Active Connections: {data['tools'].get('iftop', {}).get('total_connections', 0)}
- Top Bandwidth Users: {json.dumps(data['tools'].get('iftop', {}).get('top_connections', [])[:5], indent=2, default=str)}

### 9. PROCESS MONITORING (nethogs)
- Active Processes: {data['tools'].get('nethogs', {}).get('total_processes', 0)}
- Top Bandwidth Consumers: {json.dumps(data['tools'].get('nethogs', {}).get('top_bandwidth_users', [])[:10], indent=2, default=str)}

### 10. INTRUSION DETECTION (Suricata)
- Total Alerts: {data['tools'].get('suricata', {}).get('total_alerts', 0)}
- Alert Details: {json.dumps(data['tools'].get('suricata', {}).get('alerts', [])[:5], indent=2, default=str)}
- Network Flows: {data['tools'].get('suricata', {}).get('total_flows', 0)}
- HTTP Events: {json.dumps(data['tools'].get('suricata', {}).get('http_events', [])[:3], indent=2, default=str)}
- DNS Events: {json.dumps(data['tools'].get('suricata', {}).get('dns_events', [])[:3], indent=2, default=str)}
- TLS Events: {json.dumps(data['tools'].get('suricata', {}).get('tls_events', [])[:3], indent=2, default=str)}

### 11. IoT DEVICE SECURITY
- Total IoT Devices: {data['iot_devices']['total_iot_devices']}
- Device Categories: {json.dumps(data['iot_devices']['device_categories'], indent=2)}
- IoT Devices Details: {json.dumps(data['iot_devices']['devices'], indent=2, default=str)}

### 12. IoT SECURITY VULNERABILITIES
- Total Active Vulnerabilities: {data['iot_security']['total_vulnerabilities']}
- By Severity: {json.dumps(data['iot_security']['by_severity'], indent=2)}
- Vulnerability Details: {json.dumps(data['iot_security']['vulnerabilities'], indent=2, default=str)}

## ANALYSIS REQUEST

Please provide a comprehensive JSON response with the following structure:

{{
  "threat_level": "LOW|MEDIUM|HIGH|CRITICAL",
  "network_health_score": 0-100,
  "summary": "Brief 2-3 sentence summary of network status",
  "threats_detected": [
    {{
      "severity": "LOW|MEDIUM|HIGH|CRITICAL",
      "category": "Malware|DDoS|Scan|Exploit|Anomaly|Suspicious",
      "description": "Detailed threat description",
      "affected_ips": ["ip1", "ip2"],
      "recommended_action": "What should be done",
      "tool_source": "Which tool detected this"
    }}
  ],
  "network_insights": {{
    "total_traffic_volume": "Estimated volume",
    "most_active_protocols": ["proto1", "proto2"],
    "suspicious_connections": 0,
    "unusual_patterns": ["pattern1", "pattern2"],
    "bandwidth_anomalies": ["anomaly1", "anomaly2"]
  }},
  "device_analysis": {{
    "total_devices": {data['network_summary']['total_tracked_devices']},
    "iot_devices": {data['network_summary']['iot_devices']},
    "mobile_devices": {data['network_summary']['mobile_devices']},
    "computers": {data['network_summary']['computers']},
    "operating_systems": {json.dumps(data['network_summary']['os_distribution'])},
    "suspicious_devices": ["ip: reason for suspicion"],
    "device_breakdown": ["brief summary of each device type"]
  }},
  "http_analysis": {{
    "total_requests": 0,
    "suspicious_urls": ["url1: reason"],
    "unusual_user_agents": ["agent1: reason"]
  }},
  "iot_analysis": {{
    "total_iot_devices": {data['iot_devices']['total_iot_devices']},
    "device_categories": {json.dumps(data['iot_devices']['device_categories'])},
    "vulnerable_devices": ["ip: vulnerability description"],
    "security_recommendations": ["IoT-specific security advice"]
  }},
  "recommendations": [
    "Immediate action item 1",
    "Immediate action item 2",
    "IoT security recommendation 1",
    "IoT security recommendation 2"
  ]
}}

CRITICAL: You MUST respond with ONLY valid JSON. Do not include any text before or after the JSON. Do not include markdown code blocks. Start your response with {{ and end with }}. No explanations, no additional text, just pure JSON."""

    return prompt

def call_groq_api(prompt, api_key, config=None):
    """Call Groq API with multiple model fallbacks"""
    if not config:
        # Default model list if no config provided
        models = ["llama-3.3-70b-versatile", "llama-3.1-70b-versatile"]
    else:
        models = config.get('ai_models', {}).get('groq_models', ["llama-3.3-70b-versatile"])
    
    for model in models:
        try:
            logging.info(f"Trying Groq model: {model}")
            url = "https://api.groq.com/openai/v1/chat/completions"
            headers = {
                'Authorization': f'Bearer {api_key}',
                'Content-Type': 'application/json'
            }
            
            payload = {
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.3,
                "max_tokens": 4096
            }
            
            response = requests.post(url, headers=headers, json=payload, timeout=60)
            
            if response.status_code == 200:
                result = response.json()
                text = result['choices'][0]['message']['content']
                
                # Clean up the response text
                text = text.strip()
                
                # Extract JSON from markdown code blocks if present
                if '```json' in text:
                    text = text.split('```json')[1].split('```')[0].strip()
                elif '```' in text:
                    text = text.split('```')[1].split('```')[0].strip()
                
                # Find JSON boundaries
                start_idx = text.find('{')
                end_idx = text.rfind('}')
                if start_idx != -1 and end_idx != -1 and end_idx > start_idx:
                    text = text[start_idx:end_idx+1]
                
                try:
                    analysis = json.loads(text)
                    logging.info(f"✅ Successfully used Groq model: {model}")
                    return analysis
                except json.JSONDecodeError as e:
                    logging.warning(f"JSON decode error for {model}: {e}")
                    logging.warning(f"Response text: {text[:200]}...")
                    continue
            else:
                logging.warning(f"Groq model {model} failed: {response.status_code} - {response.text}")
                continue
                
        except Exception as e:
            logging.warning(f"Error with Groq model {model}: {e}")
            continue
    
    logging.error("All Groq models failed")
    return None

def call_openrouter_api(prompt, api_key, config=None):
    """Call OpenRouter API with multiple model fallbacks"""
    if not config:
        # Default model list if no config provided
        models = ["deepseek/deepseek-r1-distill-qwen-1.5b", "qwen/qwen-coder-480b"]
    else:
        models = config.get('ai_models', {}).get('openrouter_models', ["deepseek/deepseek-r1-distill-qwen-1.5b"])
    
    for model in models:
        try:
            logging.info(f"Trying OpenRouter model: {model}")
            url = "https://openrouter.ai/api/v1/chat/completions"
            headers = {
                'Authorization': f'Bearer {api_key}',
                'Content-Type': 'application/json',
                'HTTP-Referer': 'https://netguard-pro.local',
                'X-Title': 'NetGuard Pro AI Analysis'
            }
            
            payload = {
                "model": model,
                "messages": [{"role": "user", "content": prompt}],
                "temperature": 0.3,
                "max_tokens": 4096
            }
            
            response = requests.post(url, headers=headers, json=payload, timeout=60)
            
            if response.status_code == 200:
                result = response.json()
                text = result['choices'][0]['message']['content']
                # Extract JSON from markdown code blocks if present
                if '```json' in text:
                    text = text.split('```json')[1].split('```')[0].strip()
                elif '```' in text:
                    text = text.split('```')[1].split('```')[0].strip()
                
                logging.info(f"✅ Successfully used OpenRouter model: {model}")
                return json.loads(text)
            else:
                logging.warning(f"OpenRouter model {model} failed: {response.status_code} - {response.text}")
                continue
                
        except Exception as e:
            logging.warning(f"Error with OpenRouter model {model}: {e}")
            continue
    
    logging.error("All OpenRouter models failed")
    return None

def call_gemini_api(prompt, api_key, config=None):
    """Call Google Gemini API with multiple model fallbacks"""
    if not config:
        # Default model list if no config provided
        models = ["gemini-2.5-pro", "gemini-2.5-flash", "gemini-2.0-flash"]
    else:
        models = config.get('ai_models', {}).get('gemini_models', ["gemini-2.5-pro", "gemini-2.5-flash"])
    
    for model in models:
        try:
            logging.info(f"Trying Gemini model: {model}")
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={api_key}"
            headers = {'Content-Type': 'application/json'}
            
            payload = {
                "contents": [{
                    "parts": [{"text": prompt}]
                }],
                "generationConfig": {
                    "temperature": 0.3,
                    "topK": 40,
                    "topP": 0.95,
                    "maxOutputTokens": 4096,
                }
            }
            
            response = requests.post(
                url,
                headers=headers,
                json=payload,
                timeout=60
            )
            
            if response.status_code == 200:
                result = response.json()
                text = result['candidates'][0]['content']['parts'][0]['text']
                
                # Clean up the response text
                text = text.strip()
                
                # Extract JSON from markdown code blocks if present
                if '```json' in text:
                    text = text.split('```json')[1].split('```')[0].strip()
                elif '```' in text:
                    text = text.split('```')[1].split('```')[0].strip()
                
                # Find JSON boundaries
                start_idx = text.find('{')
                end_idx = text.rfind('}')
                if start_idx != -1 and end_idx != -1 and end_idx > start_idx:
                    text = text[start_idx:end_idx+1]
                
                try:
                    analysis = json.loads(text)
                    logging.info(f"✅ Successfully used Gemini model: {model}")
                    return analysis
                except json.JSONDecodeError as e:
                    logging.warning(f"JSON decode error for {model}: {e}")
                    logging.warning(f"Response text: {text[:200]}...")
                    continue
            else:
                logging.warning(f"Gemini model {model} failed: {response.status_code} - {response.text}")
                continue
                
        except Exception as e:
            logging.warning(f"Error with Gemini model {model}: {e}")
            continue
    
    logging.error("All Gemini models failed")
    return None

def store_ai_results(analysis):
    """Store AI analysis results in database"""
    try:
        conn = sqlite3.connect(AI_RESULTS_DB)
        cursor = conn.cursor()
        
        # Create table if not exists
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS ai_analysis (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
                threat_level TEXT,
                network_health_score INTEGER,
                summary TEXT,
                threats_detected TEXT,
                network_insights TEXT,
                device_analysis TEXT,
                http_analysis TEXT,
                iot_analysis TEXT,
                recommendations TEXT,
                raw_response TEXT
            )
        """)
        
        # Insert analysis
        cursor.execute("""
            INSERT INTO ai_analysis (
                threat_level, network_health_score, summary,
                threats_detected, network_insights, device_analysis,
                http_analysis, iot_analysis, recommendations, raw_response
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            analysis.get('threat_level'),
            analysis.get('network_health_score'),
            analysis.get('summary'),
            json.dumps(analysis.get('threats_detected', [])),
            json.dumps(analysis.get('network_insights', {})),
            json.dumps(analysis.get('device_analysis', {})),
            json.dumps(analysis.get('http_analysis', {})),
            json.dumps(analysis.get('iot_analysis', {})),
            json.dumps(analysis.get('recommendations', [])),
            json.dumps(analysis)
        ))
        
        conn.commit()
        analysis_id = cursor.lastrowid
        conn.close()
        
        logging.info(f"✓ Stored AI analysis with ID: {analysis_id}")
        return analysis_id
        
    except Exception as e:
        logging.error(f"Error storing AI results: {e}")
        return None

def main():
    """Main execution loop"""
    logging.info("=" * 60)
    logging.info("NetGuard Pro - 5-Minute AI Data Aggregator")
    logging.info("=" * 60)
    
    # Load configuration
    config = load_config()
    if not config or not config.get('ai_enabled'):
        logging.error("AI is not enabled in configuration")
        return 1
    
    gemini_key = config.get('api_keys', {}).get('gemini_api_key')
    groq_key = config.get('api_keys', {}).get('groq_api_key')
    openrouter_key = config.get('api_keys', {}).get('openrouter_api_key')
    
    if not gemini_key and not groq_key and not openrouter_key:
        logging.error("No API keys found in configuration")
        return 1
    
    interval = config.get('analysis_interval_minutes', 5) * 60
    
    logging.info(f"AI Analysis Interval: {interval} seconds ({interval//60} minutes)")
    logging.info(f"Starting continuous AI analysis...")
    
    cycle = 0
    
    try:
        while True:
            cycle += 1
            logging.info(f"\n{'='*60}")
            logging.info(f"AI Analysis Cycle {cycle}")
            logging.info(f"{'='*60}")
            
            # 1. Aggregate data
            logging.info("Step 1: Aggregating data from all 10 tools...")
            data = aggregate_data_last_5min()
            
            if not data:
                logging.warning("No data collected, skipping this cycle")
                time.sleep(interval)
                continue
            
            # Log data summary
            tool_count = sum(1 for tool in data['tools'].values() if tool)
            logging.info(f"✓ Collected data from {tool_count} tools")
            
            # 2. Build AI prompt
            logging.info("Step 2: Building AI analysis prompt...")
            prompt = build_ai_prompt(data)
            
            # 3. Call AI API with complete fallback chain: Gemini → Groq → OpenRouter
            analysis = None
            
            # Try Gemini first (with multiple models)
            if gemini_key:
                logging.info("Step 3: Trying Gemini AI models...")
                analysis = call_gemini_api(prompt, gemini_key, config)
            
            # If Gemini fails, try Groq (with multiple models)
            if not analysis and groq_key:
                logging.warning("Gemini failed, trying Groq AI models...")
                analysis = call_groq_api(prompt, groq_key, config)
            
            # If Groq fails, try OpenRouter (with multiple models)
            if not analysis and openrouter_key:
                logging.warning("Groq failed, trying OpenRouter AI models...")
                analysis = call_openrouter_api(prompt, openrouter_key, config)
            
            if analysis:
                logging.info(f"✓ AI Analysis completed")
                logging.info(f"  Threat Level: {analysis.get('threat_level')}")
                logging.info(f"  Network Health: {analysis.get('network_health_score')}/100")
                logging.info(f"  Threats Detected: {len(analysis.get('threats_detected', []))}")
                
                # 4. Store results
                logging.info("Step 4: Storing AI analysis results...")
                analysis_id = store_ai_results(analysis)
                
                if analysis_id:
                    logging.info(f"✓ Analysis cycle {cycle} completed successfully")
                else:
                    logging.error("Failed to store AI results")
            else:
                logging.error("AI analysis failed")
            
            # Wait for next cycle
            logging.info(f"\nWaiting {interval} seconds until next analysis...")
            time.sleep(interval)
            
    except KeyboardInterrupt:
        logging.info("\n✓ Shutdown signal received")
        return 0
    except Exception as e:
        logging.error(f"Fatal error: {e}")
        return 1

if __name__ == "__main__":
    sys.exit(main())

