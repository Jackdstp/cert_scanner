#!/usr/bin/env python3
"""
Certificate Inventory Scanner
Scans SSL certificates of hosts and checks for expiry.
"""

import ssl
import socket
import csv
import sys
import subprocess
from datetime import datetime
from typing import Dict, List, Optional


def read_hosts(filename: str) -> List[str]:
    """Read hostnames from file, one per line."""
    try:
        with open(filename, 'r') as f:
            hosts = [line.strip() for line in f if line.strip() and not line.startswith('#')]
        return hosts
    except FileNotFoundError:
        print(f"Error: {filename} not found")
        sys.exit(1)


def get_certificate_info_openssl(hostname: str, port: int = 443) -> Optional[Dict[str, any]]:
    """
    Use openssl command to retrieve certificate information.
    This works for both valid and expired certificates.
    """
    try:
        # Use openssl s_client to get certificate
        cmd = [
            'openssl', 's_client',
            '-connect', f'{hostname}:{port}',
            '-servername', hostname,
            '-showcerts'
        ]
        
        # Run openssl command
        result = subprocess.run(
            cmd,
            input=b'',
            capture_output=True,
            timeout=10
        )
        
        # Parse the output to get certificate
        output = result.stdout.decode('utf-8', errors='ignore')
        
        # Extract certificate portion
        cert_start = output.find('-----BEGIN CERTIFICATE-----')
        cert_end = output.find('-----END CERTIFICATE-----', cert_start)
        
        if cert_start == -1 or cert_end == -1:
            return None
        
        cert_pem = output[cert_start:cert_end + len('-----END CERTIFICATE-----')]
        
        # Write cert to temp file and parse it
        import tempfile
        import os
        with tempfile.NamedTemporaryFile(mode='w', suffix='.pem', delete=False) as f:
            f.write(cert_pem)
            temp_cert_path = f.name
        
        try:
            # Get certificate details
            result = subprocess.run(
                ['openssl', 'x509', '-in', temp_cert_path, '-noout',
                 '-subject', '-issuer', '-enddate'],
                capture_output=True, text=True, timeout=5
            )
            
            if result.returncode != 0:
                return None
            
            # Parse output
            subject_cn = 'N/A'
            issuer_cn = 'N/A'
            expiry_date_str = None
            
            for line in result.stdout.strip().split('\n'):
                if line.startswith('subject='):
                    subject_str = line.replace('subject=', '')
                    # Extract CN
                    if 'CN=' in subject_str or 'CN =' in subject_str:
                        cn_part = subject_str.split('CN')[-1].strip(' =')
                        subject_cn = cn_part.split(',')[0].strip()
                        
                elif line.startswith('issuer='):
                    issuer_str = line.replace('issuer=', '')
                    if 'CN=' in issuer_str or 'CN =' in issuer_str:
                        cn_part = issuer_str.split('CN')[-1].strip(' =')
                        issuer_cn = cn_part.split(',')[0].strip()
                        
                elif line.startswith('notAfter='):
                    expiry_date_str = line.replace('notAfter=', '')
            
            if not expiry_date_str:
                return None
            
            # Parse expiry date
            expiry_date = datetime.strptime(expiry_date_str, '%b %d %H:%M:%S %Y %Z')
            days_to_expiry = (expiry_date - datetime.utcnow()).days
            
            return {
                'host': hostname,
                'subject': subject_cn,
                'issuer': issuer_cn,
                'days_to_expiry': days_to_expiry,
                'expiry_date': expiry_date.strftime('%Y-%m-%d'),
                'status': 'expired' if days_to_expiry < 0 else 'valid'
            }
            
        finally:
            try:
                os.unlink(temp_cert_path)
            except:
                pass
                
    except subprocess.TimeoutExpired:
        print(f"Error: Connection timeout for {hostname}")
        return None
    except Exception as e:
        print(f"Error: Unexpected error for {hostname}: {e}")
        return None


def get_certificate_info(hostname: str, port: int = 443) -> Optional[Dict[str, any]]:
    """
    Connect to host and retrieve SSL certificate information.
    Falls back to openssl if standard library method fails.
    """
    # Try standard library first (works for valid certs)
    context = ssl.create_default_context()
    
    try:
        with socket.create_connection((hostname, port), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                
                # Extract subject (Common Name)
                subject = dict(x[0] for x in cert['subject'])
                subject_cn = subject.get('commonName', 'N/A')
                
                # Extract issuer
                issuer = dict(x[0] for x in cert['issuer'])
                issuer_cn = issuer.get('commonName', 'N/A')
                
                # Calculate days to expiry
                expiry_date_str = cert['notAfter']
                expiry_date = datetime.strptime(expiry_date_str, '%b %d %H:%M:%S %Y %Z')
                days_to_expiry = (expiry_date - datetime.utcnow()).days
                
                return {
                    'host': hostname,
                    'subject': subject_cn,
                    'issuer': issuer_cn,
                    'days_to_expiry': days_to_expiry,
                    'expiry_date': expiry_date.strftime('%Y-%m-%d'),
                    'status': 'expired' if days_to_expiry < 0 else 'valid'
                }
                
    except ssl.SSLCertVerificationError:
        # Certificate verification failed - try with openssl
        return get_certificate_info_openssl(hostname, port)
        
    except socket.gaierror:
        print(f"Error: Could not resolve hostname {hostname}")
        return None
    except socket.timeout:
        print(f"Error: Connection timeout for {hostname}")
        return None
    except Exception as e:
        # Try openssl as fallback
        return get_certificate_info_openssl(hostname, port)


def write_report(results: List[Dict[str, any]], filename: str = 'cert_report.csv'):
    """Write certificate information to CSV file."""
    with open(filename, 'w', newline='') as csvfile:
        fieldnames = ['host', 'subject', 'issuer', 'days_to_expiry']
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        
        writer.writeheader()
        for result in results:
            writer.writerow({
                'host': result['host'],
                'subject': result['subject'],
                'issuer': result['issuer'],
                'days_to_expiry': result['days_to_expiry']
            })


def main():
    """Main function to scan certificates and check expiry."""
    print("=" * 60)
    print("Certificate Inventory Scanner")
    print("=" * 60)
    print()
    
    # Configuration
    EXPIRY_THRESHOLD_DAYS = 30
    hosts_file = 'hosts.txt'
    report_file = 'cert_report.csv'
    
    # Read hosts
    hosts = read_hosts(hosts_file)
    print(f"Scanning {len(hosts)} host(s)...\n")
    
    # Scan certificates
    results = []
    expiring_soon = []
    
    for hostname in hosts:
        print(f"Checking {hostname}...", end=' ')
        cert_info = get_certificate_info(hostname)
        
        if cert_info:
            results.append(cert_info)
            days = cert_info['days_to_expiry']
            
            if days < 0:
                print(f"❌ EXPIRED {abs(days)} days ago!")
                expiring_soon.append(cert_info)
            elif days < EXPIRY_THRESHOLD_DAYS:
                print(f"⚠️  EXPIRING SOON ({days} days)")
                expiring_soon.append(cert_info)
            else:
                print(f"✓ OK ({days} days)")
            
            print(f"  Subject: {cert_info['subject']}")
            print(f"  Issuer: {cert_info['issuer']}")
            print(f"  Expires: {cert_info['expiry_date']}")
            print()
    
    # Write report
    if results:
        write_report(results, report_file)
        print(f"Report written to {report_file}")
        print()
    
    # Summary
    print("=" * 60)
    print("SUMMARY")
    print("=" * 60)
    print(f"Total hosts scanned: {len(hosts)}")
    print(f"Successful scans: {len(results)}")
    print(f"Failed scans: {len(hosts) - len(results)}")
    print(f"Certificates expiring within {EXPIRY_THRESHOLD_DAYS} days: {len(expiring_soon)}")
    print()
    
    # Exit with appropriate code
    if expiring_soon:
        print("❌ ALERT: One or more certificates are expiring soon or expired!")
        print("\nAffected hosts:")
        for cert in expiring_soon:
            status = "EXPIRED" if cert['days_to_expiry'] < 0 else "EXPIRING SOON"
            print(f"  - {cert['host']}: {status} ({cert['days_to_expiry']} days)")
        print()
        sys.exit(2)
    else:
        print("✓ All certificates are valid and not expiring soon.")
        sys.exit(0)


if __name__ == '__main__':
    main()
