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
    self.included_domains = [ domain ]

  def IPArray(self,ip_version='4'):
    ips = []
    CheckedDomains = []

    while True:
      remaining = set(self.included_domains) - set(CheckedDomains)
      if not remaining:
        break
      for domain in self.included_domains:
        if domain not in CheckedDomains:
          NewIncludes = self.FindIncludes(domain)
          for entry in NewIncludes:
            self.included_domains.append(entry)
          CheckedDomains.append(domain)

    for domain in self.included_domains:
      data = self.Worker(domain,ip_version)
      for entry in data:
        ips.append(entry)
    return sorted(list(set(ips)),key=ip_sorter[ip_version])

  def FindIncludes(self,domain):
    includes = []

    entries = self.GetSPFArray(domain)

    for entry in entries:
      regex = re.match(r'^\+?(?:include:|(?:exp|redirect)=)(?P<value>.*)',entry)
      if regex:
        if regex.group('value') not in self.included_domains:
          includes.append(regex.group('value'))
    return sorted(list(set(includes)))

  def GetSPFArray(self, domain):
    results = dns_request_unicode(domain,'TXT')
    for rrset in results:
      if re.match(r'v=spf1 ',rrset):
        return sorted(list(set(rrset.lower().split())))
    # Default return
    return []

def Worker(self, domain, ip_version):
    """TODO: Implement this function"""
    ips = []
    spf_array = self.GetSPFArray(domain)
    
    for entry in spf_array:
        # Handle ip4: mechanism
        if entry.startswith('ip4:') and ip_version == '4':
            ip_range = entry[4:]  # Remove 'ip4:' prefix
            ips.append(ip_range)
        
        # Handle ip6: mechanism  
        elif entry.startswith('ip6:') and ip_version == '6':
            ip_range = entry[4:]  # Remove 'ip6:' prefix
            ips.append(ip_range)
        
        # Handle a: mechanism (A records)
        elif entry.startswith('a:') and ip_version == '4':
            target_domain = entry[2:]  # Remove 'a:' prefix
            a_records = dns_request_unicode(target_domain, 'A')
            ips.extend(a_records)
        
        # Handle a mechanism without colon (just 'a')
        elif entry == 'a' and ip_version == '4':
            a_records = dns_request_unicode(domain, 'A')
            ips.extend(a_records)
        
        # Handle aaaa: mechanism (AAAA records)
        elif entry.startswith('aaaa:') and ip_version == '6':
            target_domain = entry[5:]  # Remove 'aaaa:' prefix
            aaaa_records = dns_request_unicode(target_domain, 'AAAA')
            ips.extend(aaaa_records)
        
        # Handle mx: mechanism
        elif entry.startswith('mx:'):
            target_domain = entry[3:]  # Remove 'mx:' prefix
            mx_records = dns_request_unicode(target_domain, 'MX')
            for mx_host in mx_records:
                if ip_version == '4':
                    a_records = dns_request_unicode(mx_host, 'A')
                    ips.extend(a_records)
                elif ip_version == '6':
                    aaaa_records = dns_request_unicode(mx_host, 'AAAA')
                    ips.extend(aaaa_records)
        
        # Handle mx mechanism without colon (just 'mx')
        elif entry == 'mx':
            mx_records = dns_request_unicode(domain, 'MX')
            for mx_host in mx_records:
                if ip_version == '4':
                    a_records = dns_request_unicode(mx_host, 'A')
                    ips.extend(a_records)
                elif ip_version == '6':
                    aaaa_records = dns_request_unicode(mx_host, 'AAAA')
                    ips.extend(aaaa_records)
    
    return ips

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
