import dns.resolver
import re
import argparse
import ipaddress

# Support unicode parameter in Python2 and Python3
try:
  #Python2
  unicode
except NameError:
  #Python3
  unicode = str

def dns_request_unicode(hostname,record_type,*args,**kwargs):
  output = []
  try:
    result = dns.resolver.query(hostname,record_type,*args,**kwargs)
  except (dns.resolver.NoAnswer,dns.resolver.NXDOMAIN):
    return output
  for entry in result:
    if record_type == "A":
      value = entry.address
      if type(value) is not unicode:
        value = value.decode('utf-8')
      output.append(value)
    elif record_type == "AAAA":
      value = entry.address
      if type(value) is not unicode:
        value = value.decode('utf-8')
      output.append(value)
    elif record_type == "MX":
      try:
        value = entry.exchange.decode('utf-8')
      except AttributeError as err:
        if err.args[0] == "'Name' object has no attribute 'decode'":
          value = unicode(entry.exchange)
        else:
          raise
      output.append(value)
    elif record_type == "TXT":
      value_array = []
      for ent in entry.strings:
        if type(ent) is not unicode:
          value_array.append(ent.decode('utf-8'))
        else:
          value_array.append(ent)
      value = ''.join(value_array)
      output.append(value)
  return output

ip_sorter = {
  '4': lambda addr: int(ipaddress.IPv4Address(addr.split('/')[0])),
  '6': lambda addr: int(ipaddress.IPv6Address(addr.split('/')[0]))
}

class SPF2IP:

    def __init__(self, domain):
        """TODO: Implement this function"""
        self.domain = domain
        self.ipv4_addresses = []
        self.ipv6_addresses = []
        self.Worker(domain, '4')
        self.Worker(domain, '6')

    def IPArray(self, ip_version='4'):
        """TODO: Implement this function"""
        if ip_version == '4':
            return sorted(list(set(self.ipv4_addresses)), key=ip_sorter['4'])
        elif ip_version == '6':
            return sorted(list(set(self.ipv6_addresses)), key=ip_sorter['6'])
        return []

    def FindIncludes(self, domain):
        """TODO: Implement this function"""
        includes = []
        spf_records = self.GetSPFArray(domain)
        
        for spf_record in spf_records:
            # Split SPF record into mechanisms
            mechanisms = spf_record.split()
            for mechanism in mechanisms:
                if mechanism.startswith('include:'):
                    include_domain = mechanism[8:]  # Remove 'include:' prefix
                    includes.append(include_domain)
        
        return includes

    def GetSPFArray(self, domain):
        """TODO: Implement this function"""
        txt_records = dns_request_unicode(domain, 'TXT')
        spf_records = []
        
        for record in txt_records:
            # SPF records start with "v=spf1"
            if record.startswith('v=spf1'):
                spf_records.append(record)
        
        return spf_records

    def Worker(self, domain, ip_version):
        """TODO: Implement this function"""
        spf_records = self.GetSPFArray(domain)
        
        for spf_record in spf_records:
            mechanisms = spf_record.split()
            
            for mechanism in mechanisms:
                # Handle ip4: and ip6: mechanisms
                if mechanism.startswith('ip4:') and ip_version == '4':
                    ip_addr = mechanism[4:]  # Remove 'ip4:' prefix
                    self.ipv4_addresses.append(ip_addr)
                elif mechanism.startswith('ip6:') and ip_version == '6':
                    ip_addr = mechanism[4:]  # Remove 'ip6:' prefix
                    self.ipv6_addresses.append(ip_addr)
                
                # Handle 'a' mechanism - lookup A/AAAA records
                elif mechanism == 'a' or mechanism.startswith('a:'):
                    if mechanism == 'a':
                        lookup_domain = domain
                    else:
                        lookup_domain = mechanism[2:]  # Remove 'a:' prefix
                    
                    if ip_version == '4':
                        a_records = dns_request_unicode(lookup_domain, 'A')
                        self.ipv4_addresses.extend(a_records)
                    elif ip_version == '6':
                        aaaa_records = dns_request_unicode(lookup_domain, 'AAAA')
                        self.ipv6_addresses.extend(aaaa_records)
                
                # Handle 'mx' mechanism - lookup MX records then their A/AAAA
                elif mechanism == 'mx' or mechanism.startswith('mx:'):
                    if mechanism == 'mx':
                        lookup_domain = domain
                    else:
                        lookup_domain = mechanism[3:]  # Remove 'mx:' prefix
                    
                    mx_records = dns_request_unicode(lookup_domain, 'MX')
                    for mx_host in mx_records:
                        if ip_version == '4':
                            a_records = dns_request_unicode(mx_host, 'A')
                            self.ipv4_addresses.extend(a_records)
                        elif ip_version == '6':
                            aaaa_records = dns_request_unicode(mx_host, 'AAAA')
                            self.ipv6_addresses.extend(aaaa_records)
        
        # Process includes recursively
        includes = self.FindIncludes(domain)
        for include_domain in includes:
            self.Worker(include_domain, ip_version)

def main():
  parser = argparse.ArgumentParser(description="Script to extract IP addresses from a SPF record into a list")
  parser.add_argument('--domain',required=True,help='Domain for which the IP addresses should be extracted')
  parser.add_argument('--ip-version',choices=['4','6'],default='4',help='Define version of IP list to extract')

  args = parser.parse_args()

  lookup = SPF2IP(args.domain)
  if lookup:
    for ip in lookup.IPArray(args.ip_version):
      print(ip)

if __name__ == "__main__":
    main()
