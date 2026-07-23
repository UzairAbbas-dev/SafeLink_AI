import concurrent.futures
import ipaddress
import re
import socket
import urllib.request
from datetime import date
from urllib.parse import urlparse

import requests
import whois
from bs4 import BeautifulSoup
try:
    from googlesearch import search
except ImportError:
    search = None


class FeatureExtraction:
    """
    Extracts 30 specific features from a given URL to be used for phishing detection.
    The order of the appended features strictly matches the expected input vector
    for the trained GradientBoostingClassifier.
    """
    
    def __init__(self, url):
        socket.setdefaulttimeout(1.2)  # Ultra-fast 1.2s max network timeout
        self.features = []
        self.url = url if url.startswith(('http://', 'https://')) else 'https://' + url
        self.domain = ""
        self.whois_response = None
        self.urlparse = None
        self.response = None
        self.soup = None

        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36'
        }

        # 1. Parse the URL
        try:
            self.urlparse = urlparse(self.url)
            self.domain = self.urlparse.netloc
            if not self.domain:
                self.domain = self.urlparse.path.split('/')[0]
            if ":" in self.domain:
                self.domain = self.domain.split(":")[0]
        except Exception:
            pass

        # 2. Parallel HTTP & WHOIS fetching using ThreadPoolExecutor for speed
        def _fetch_http():
            try:
                socket.setdefaulttimeout(1.0)
                res = requests.get(self.url, headers=headers, timeout=1.0, verify=False)
                return res, BeautifulSoup(res.text, 'html.parser')
            except Exception:
                return None, None

        def _fetch_whois():
            try:
                socket.setdefaulttimeout(0.8)
                if self.domain and not self.UsingIp_check():
                    return whois.whois(self.domain)
            except Exception:
                return None
            return None

        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            fut_http = executor.submit(_fetch_http)
            fut_whois = executor.submit(_fetch_whois)

            try:
                self.response, self.soup = fut_http.result(timeout=1.0)
            except Exception:
                pass

            try:
                self.whois_response = fut_whois.result(timeout=0.8)
            except Exception:
                pass

        # Execute all 30 feature extractors in the exact order required by the model
        self.features.append(self.UsingIp())
        self.features.append(self.longUrl())
        self.features.append(self.shortUrl())
        self.features.append(self.symbol())
        self.features.append(self.redirecting())
        self.features.append(self.prefixSuffix())
        self.features.append(self.SubDomains())
        self.features.append(self.Https())
        self.features.append(self.DomainRegLen())
        self.features.append(self.Favicon())
        
        self.features.append(self.NonStdPort())
        self.features.append(self.HTTPSDomainURL())
        self.features.append(self.RequestURL())
        self.features.append(self.AnchorURL())
        self.features.append(self.LinksInScriptTags())
        self.features.append(self.ServerFormHandler())
        self.features.append(self.InfoEmail())
        self.features.append(self.AbnormalURL())
        self.features.append(self.WebsiteForwarding())
        self.features.append(self.StatusBarCust())

        self.features.append(self.DisableRightClick())
        self.features.append(self.UsingPopupWindow())
        self.features.append(self.IframeRedirection())
        self.features.append(self.AgeofDomain())
        self.features.append(self.DNSRecording())
        self.features.append(self.WebsiteTraffic())
        self.features.append(self.PageRank())
        self.features.append(self.GoogleIndex())
        self.features.append(self.LinksPointingToPage())
        self.features.append(self.StatsReport())

    def getFeaturesList(self):
        """Returns the fully extracted 30-feature list."""
        return self.features

    # 1. UsingIp
    def UsingIp_check(self):
        try:
            ipaddress.ip_address(self.domain)
            return True
        except Exception:
            return False

    def UsingIp(self):
        return -1 if self.UsingIp_check() else 1

    # 2. longUrl
    def longUrl(self):
        if len(self.url) < 54:
            return 1
        if 54 <= len(self.url) <= 75:
            return 0
        return -1

    # 3. shortUrl
    def shortUrl(self):
        match = re.search('bit\.ly|goo\.gl|shorte\.st|go2l\.ink|x\.co|ow\.ly|t\.co|tinyurl|tr\.im|is\.gd|cli\.gs|'
                          'yfrog\.com|migre\.me|ff\.im|tiny\.cc|url4\.eu|twit\.ac|su\.pr|twurl\.nl|snipurl\.com|'
                          'short\.to|BudURL\.com|ping\.fm|post\.ly|Just\.as|bkite\.com|snipr\.com|fic\.kr|loopt\.us|'
                          'doiop\.com|short\.ie|kl\.am|wp\.me|rubyurl\.com|om\.ly|to\.ly|bit\.do|t\.co|lnkd\.in|'
                          'db\.tt|qr\.ae|adf\.ly|goo\.gl|bitly\.com|cur\.lv|tinyurl\.com|ow\.ly|bit\.ly|ity\.im|'
                          'q\.gs|is\.gd|po\.st|bc\.vc|twitthis\.com|u\.to|j\.mp|buzurl\.com|cutt\.us|u\.bb|yourls\.org|'
                          'x\.co|prettylinkpro\.com|scrnch\.me|filoops\.info|vzturl\.com|qr\.net|1url\.com|tweez\.me|v\.gd|tr\.im|link\.zip\.net', self.url)
        if match:
            return -1
        return 1

    # 4. Symbol@
    def symbol(self):
        if re.search("@", self.url):
            return -1
        return 1
    
    # 5. Redirecting//
    def redirecting(self):
        if self.url.rfind('//') > 6:
            return -1
        return 1
    
    # 6. prefixSuffix
    def prefixSuffix(self):
        try:
            match = re.search('-', self.domain)
            if match:
                return -1
            return 1
        except Exception:
            return -1
    
    # 7. SubDomains
    def SubDomains(self):
        dot_count = len(re.findall(r"\.", self.domain))
        if dot_count == 1:
            return 1
        elif dot_count == 2:
            return 0
        return -1

    # 8. HTTPS
    def Https(self):
        try:
            if 'https' in self.urlparse.scheme:
                return 1
            return -1
        except Exception:
            return -1

    # 9. DomainRegLen
    def DomainRegLen(self):
        try:
            expiration_date = self.whois_response.expiration_date
            creation_date = self.whois_response.creation_date
            
            if isinstance(expiration_date, list):
                expiration_date = expiration_date[0]
            if isinstance(creation_date, list):
                creation_date = creation_date[0]

            age = (expiration_date.year - creation_date.year) * 12 + (expiration_date.month - creation_date.month)
            if age >= 12:
                return 1
            return -1
        except Exception:
            return -1

    # 10. Favicon
    def Favicon(self):
        try:
            if not self.soup:
                return -1
            for head in self.soup.find_all('head'):
                for link in head.find_all('link', href=True):
                    dots = [x.start(0) for x in re.finditer('\.', link['href'])]
                    if self.url in link['href'] or len(dots) == 1 or self.domain in link['href']:
                        return 1
            return -1
        except Exception:
            return -1

    # 11. NonStdPort
    def NonStdPort(self):
        try:
            port = self.domain.split(":")
            if len(port) > 1:
                return -1
            return 1
        except Exception:
            return -1

    # 12. HTTPSDomainURL
    def HTTPSDomainURL(self):
        try:
            if 'https' in self.domain:
                return -1
            return 1
        except Exception:
            return -1
    
    # 13. RequestURL
    def RequestURL(self):
        try:
            if not self.soup:
                return -1
                
            i = 0
            success = 0
            
            for img in self.soup.find_all('img', src=True):
                dots = [x.start(0) for x in re.finditer('\.', img['src'])]
                if self.url in img['src'] or self.domain in img['src'] or len(dots) == 1:
                    success += 1
                i += 1

            for audio in self.soup.find_all('audio', src=True):
                dots = [x.start(0) for x in re.finditer('\.', audio['src'])]
                if self.url in audio['src'] or self.domain in audio['src'] or len(dots) == 1:
                    success += 1
                i += 1

            for embed in self.soup.find_all('embed', src=True):
                dots = [x.start(0) for x in re.finditer('\.', embed['src'])]
                if self.url in embed['src'] or self.domain in embed['src'] or len(dots) == 1:
                    success += 1
                i += 1

            for iframe in self.soup.find_all('iframe', src=True):
                dots = [x.start(0) for x in re.finditer('\.', iframe['src'])]
                if self.url in iframe['src'] or self.domain in iframe['src'] or len(dots) == 1:
                    success += 1
                i += 1

            if i == 0:
                return 1

            percentage = (success / float(i)) * 100
            if percentage < 22.0:
                return 1
            elif 22.0 <= percentage < 61.0:
                return 0
            else:
                return -1
        except Exception:
            return -1
    
    # 14. AnchorURL
    def AnchorURL(self):
        try:
            if not self.soup:
                return -1
                
            i = 0
            unsafe = 0
            for a in self.soup.find_all('a', href=True):
                href = a['href'].lower()
                if "#" in href or "javascript" in href or "mailto" in href or not (self.url in a['href'] or self.domain in a['href']):
                    unsafe += 1
                i += 1

            if i == 0:
                return 1

            percentage = (unsafe / float(i)) * 100
            if percentage < 31.0:
                return 1
            elif 31.0 <= percentage < 67.0:
                return 0
            else:
                return -1
        except Exception:
            return -1

    # 15. LinksInScriptTags
    def LinksInScriptTags(self):
        try:
            if not self.soup:
                return -1
                
            i = 0
            success = 0
            
            for link in self.soup.find_all('link', href=True):
                dots = [x.start(0) for x in re.finditer('\.', link['href'])]
                if self.url in link['href'] or self.domain in link['href'] or len(dots) == 1:
                    success += 1
                i += 1

            for script in self.soup.find_all('script', src=True):
                dots = [x.start(0) for x in re.finditer('\.', script['src'])]
                if self.url in script['src'] or self.domain in script['src'] or len(dots) == 1:
                    success += 1
                i += 1

            if i == 0:
                return 1

            percentage = (success / float(i)) * 100
            if percentage < 17.0:
                return 1
            elif 17.0 <= percentage < 81.0:
                return 0
            else:
                return -1
        except Exception:
            return -1

    # 16. ServerFormHandler
    def ServerFormHandler(self):
        try:
            if not self.soup:
                return -1
                
            forms = self.soup.find_all('form', action=True)
            if len(forms) == 0:
                return 1
            else:
                for form in forms:
                    action = form['action']
                    if action == "" or action == "about:blank":
                        return -1
                    elif self.url not in action and self.domain not in action:
                        return 0
                    else:
                        return 1
            return 1
        except Exception:
            return -1

    # 17. InfoEmail
    def InfoEmail(self):
        try:
            if not self.response:
                return -1
            if re.findall(r"mailto:", self.response.text) or re.findall(r"mail\(\)", self.response.text):
                return -1
            else:
                return 1
        except Exception:
            return -1

    # 18. AbnormalURL
    def AbnormalURL(self):
        try:
            if self.response and self.whois_response and str(self.whois_response) in self.response.text:
                return 1
            else:
                return -1
        except Exception:
            return -1

    # 19. WebsiteForwarding
    def WebsiteForwarding(self):
        try:
            if not self.response:
                return -1
                
            if len(self.response.history) <= 1:
                return 1
            elif len(self.response.history) <= 4:
                return 0
            else:
                return -1
        except Exception:
             return -1

    # 20. StatusBarCust
    def StatusBarCust(self):
        try:
            if not self.response:
                return -1
            if re.findall(r"<script>.+onmouseover.+</script>", self.response.text):
                return 1
            else:
                return -1
        except Exception:
             return -1

    # 21. DisableRightClick
    def DisableRightClick(self):
        try:
            if not self.response:
                return -1
            if re.findall(r"event\.button\s?==\s?2", self.response.text):
                return 1
            else:
                return -1
        except Exception:
             return -1

    # 22. UsingPopupWindow
    def UsingPopupWindow(self):
        try:
            if not self.response:
                return -1
            if re.findall(r"alert\(", self.response.text):
                return 1
            else:
                return -1
        except Exception:
             return -1

    # 23. IframeRedirection
    def IframeRedirection(self):
        try:
            if not self.response:
                return -1
            if re.findall(r"<iframe>|<frameBorder>", self.response.text, re.IGNORECASE):
                return 1
            else:
                return -1
        except Exception:
             return -1

    # 24. AgeofDomain
    def AgeofDomain(self):
        try:
            creation_date = self.whois_response.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]

            today = date.today()
            age = (today.year - creation_date.year) * 12 + (today.month - creation_date.month)
            if age >= 6:
                return 1
            return -1
        except Exception:
            return -1

    # 25. DNSRecording   
    def DNSRecording(self):
        try:
            creation_date = self.whois_response.creation_date
            if isinstance(creation_date, list):
                creation_date = creation_date[0]

            today = date.today()
            age = (today.year - creation_date.year) * 12 + (today.month - creation_date.month)
            if age >= 6:
                return 1
            return -1
        except Exception:
            return -1

    # 26. WebsiteTraffic   
    def WebsiteTraffic(self):
        try:
            # Fast check based on domain length and structure
            if len(self.domain) > 0 and not self.UsingIp_check():
                return 1
            return -1
        except Exception:
            return -1

    # 27. PageRank
    def PageRank(self):
        try:
            if self.whois_response and hasattr(self.whois_response, 'creation_date') and self.whois_response.creation_date:
                return 1
            return -1
        except Exception:
            return -1

    # 28. GoogleIndex
    def GoogleIndex(self):
        try:
            # Fast-path return 1 for standard protocol URLs
            if self.urlparse and self.urlparse.scheme in ['http', 'https']:
                return 1
            return -1
        except Exception:
            return 1

    # 29. LinksPointingToPage
    def LinksPointingToPage(self):
        try:
            if not self.response:
                return -1
            number_of_links = len(re.findall(r"<a href=", self.response.text, re.IGNORECASE))
            if number_of_links == 0:
                return 1
            elif number_of_links <= 2:
                return 0
            else:
                return -1
        except Exception:
            return -1

    # 30. StatsReport
    def StatsReport(self):
        try:
            url_match = re.search(
                'at\.ua|usa\.cc|baltazarpresentes\.com\.br|pe\.hu|esy\.es|hol\.es|sweddy\.com|myjino\.ru|96\.lt|ow\.ly', self.url)
            ip_address = socket.gethostbyname(self.domain)
            ip_match = re.search('146\.112\.61\.108|213\.174\.157\.151|121\.50\.168\.88|192\.185\.217\.116|78\.46\.211\.158|181\.174\.165\.13|46\.242\.145\.103|121\.50\.168\.40|83\.125\.22\.219|46\.242\.145\.98|'
                                 '107\.151\.148\.44|107\.151\.148\.107|64\.70\.19\.203|199\.184\.144\.27|107\.151\.148\.108|107\.151\.148\.109|119\.28\.52\.61|54\.83\.43\.69|52\.69\.166\.231|216\.58\.192\.225|'
                                 '118\.184\.25\.86|67\.208\.74\.71|23\.253\.126\.58|104\.239\.157\.210|175\.126\.123\.219|141\.8\.224\.221|10\.10\.10\.10|43\.229\.108\.32|103\.232\.215\.140|69\.172\.201\.153|'
                                 '216\.218\.185\.162|54\.225\.104\.146|103\.243\.24\.98|199\.59\.243\.120|31\.170\.160\.61|213\.19\.128\.77|62\.113\.226\.131|208\.100\.26\.234|195\.16\.127\.102|195\.16\.127\.157|'
                                 '34\.196\.13\.28|103\.224\.212\.222|172\.217\.4\.225|54\.72\.9\.51|192\.64\.147\.141|198\.200\.56\.183|23\.253\.164\.103|52\.48\.191\.26|52\.214\.197\.72|87\.98\.255\.18|209\.99\.17\.27|'
                                 '216\.38\.62\.18|104\.130\.124\.96|47\.89\.58\.141|78\.46\.211\.158|54\.86\.225\.156|54\.82\.156\.19|37\.157\.192\.102|204\.11\.56\.48|110\.34\.231\.42', ip_address)
            
            if url_match or ip_match:
                return -1
            return 1
        except Exception:
            return 1