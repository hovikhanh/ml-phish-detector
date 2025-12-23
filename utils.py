# utils.py
import re
import math
import tldextract
import Levenshtein
from bs4 import BeautifulSoup
from urllib.parse import urlparse

class FeatureExtractor:
    def __init__(self):
        self.common_tlds = {'com', 'org', 'net', 'edu', 'gov', 'gob', 'vn'}
        # self.tech_mapping = {
        #     'NT2': 'Google Analytics', 'NT3': 'Google Tag Manager', 'NT4': 'Facebook',
        #     'NT5': 'PHP', 'NT6': 'Apache', 'NT7': 'Google Font API',
        #     'NT8': 'jQuery Migrate', 'NT9': 'jQuery', 'NT10': 'CloudFlare', 'NT11': 'Bootstrap'
        # }
        self.special_chars = ['-', '.', '/', '@', '?', '=', '_', '&', ' ']
        self.sensitive_words = [
            'login', 'secure', 'account', 'update', 'banking', 'signin',
            'verify', 'confirm', 'service', 'paypal', 'ebay', 'apple', 'google', 'facebook'
        ]
        self.urgent_words = [
            'urgent', 'suspend', 'limited', 'restrict', 'verify', 'immediately',
            'unauthorized', 'lock', 'detect', 'risk', '24 hours', 'khóa', 'cảnh báo'
        ]

    def _calculate_entropy(self, text):
        if not text: return 0
        entropy = 0
        for x in set(text):
            p_x = float(text.count(x)) / len(text)
            entropy += - p_x * math.log(p_x, 2)
        return entropy

    def _is_ip_address(self, domain):
        pattern = r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$"
        return 1 if re.match(pattern, domain) else 0

    def _get_link_type(self, href, base_domain):
        if href is None: return 'null'
        href = href.strip()
        if href == '' or href == '#': return 'empty_or_same'
        try:
            if href.startswith('javascript'): return 'empty_or_same'
            if href.startswith('/'): return 'internal'
            if base_domain in href: return 'internal'
            if href.startswith('http'): return 'external'
            return 'internal'
        except:
            return 'null'

    def extract(self, url, html_content):
        """Trích xuất vector đặc trưng từ URL và HTML"""
        features = {}

        if not isinstance(url, str) or not isinstance(html_content, str):
            return None

        try:
            ext = tldextract.extract(url)
            subdomain, domain, suffix = ext.subdomain, ext.domain, ext.suffix
            base_domain = f"{domain}.{suffix}"
            parsed_url = urlparse(url)
            path = parsed_url.path
        except:
            return None

        features['U1'] = len(subdomain.split('.')) if subdomain else 0
        features['U2'] = 1 if 'com' in subdomain.split('.') else 0
        features['U3'] = self._is_ip_address(domain)
        features['NU4'] = 0 if suffix in self.common_tlds else 1
        features['U5.1'] = len(subdomain)
        features['U5.2'] = len(domain)
        features['U5.3'] = len(path)
        features['U6.1'] = sum(c.isdigit() for c in subdomain)
        features['U6.2'] = sum(c.isdigit() for c in domain)
        features['U6.3'] = sum(c.isdigit() for c in path)
        for i, char in enumerate(self.special_chars):
            features[f'U7.{i+1}'] = url.count(char)
        features['NU8.1'] = 1 if self._calculate_entropy(subdomain) > 3.5 else 0
        features['U8.2'] = 1 if self._calculate_entropy(domain) > 3.8 else 0

        url_lower = url.lower()
        features['U_Sensitive_Count'] = sum(1 for w in self.sensitive_words if w in url_lower)
        total_len = len(url)
        features['U_Special_Ratio'] = sum(url.count(c) for c in self.special_chars) / total_len if total_len > 0 else 0

        try:
            soup = BeautifulSoup(html_content, 'html.parser')
        except:
            soup = BeautifulSoup("", 'html.parser')

        links = soup.find_all('a')
        l_counts = {'ext': 0, 'int': 0, 'same': 0, 'empty': 0, 'null': 0}
        total_links = len(links)

        for link in links:
            h = link.get('href')
            l_type = 'null' if h is None else ('empty' if 'void(0)' in str(h) else self._get_link_type(h, base_domain))
            if l_type == 'empty_or_same': l_type = 'same'
            if l_type == 'external': l_type = 'ext'
            if l_type == 'internal': l_type = 'int'
            l_counts[l_type] = l_counts.get(l_type, 0) + 1

        features['H1.1'] = l_counts['ext']
        features['H1.2'] = l_counts['int']
        features['H1.3'] = l_counts['same']
        features['H1.4'] = l_counts['empty']
        features['H1.5'] = l_counts['null']

        body_text = soup.body.get_text() if soup.body else ""
        features['NH2.1'] = len(body_text)
        features['NH2.2'] = len(soup.find_all())
        features['NH3'] = 1 if "base64," in html_content[:5000] else 0

        features['H_Ext_Ratio'] = l_counts['ext'] / total_links if total_links > 0 else 0
        features['H_Null_Ratio'] = (l_counts['null'] + l_counts['empty']) / total_links if total_links > 0 else 0

        features['H_Script_Count'] = len(soup.find_all('script'))
        features['H_Iframe_Count'] = len(soup.find_all('iframe'))
        features['H_Hidden_Count'] = str(soup).count('display:none') + str(soup).count('visibility:hidden')

        forms = soup.find_all('form')
        features['H_Form_Count'] = len(forms)
        suspicious_form = 0
        for form in forms:
            action = form.get('action', '').strip().lower()
            if action == '' or action == '#' or action == 'about:blank':
                suspicious_form = 1
            elif action.startswith('http') and base_domain not in action:
                suspicious_form = 1
        features['H_Suspicious_Form'] = suspicious_form

        title = soup.title.string.lower() if soup.title and soup.title.string else ""
        cop_match = re.search(r'(?:©|copyright)\s*(?:20\d{2})?\s*([a-zA-Z0-9\s\.]+)', html_content, re.IGNORECASE)
        cop_txt = cop_match.group(1).strip().lower() if cop_match else ""

        features['Y1'] = 1 if cop_txt else 0
        features['NY2'] = str(soup).lower().count(domain.lower()) if domain else 0

        def check(s1, s2, mode):
            if not s1 or not s2: return 0
            if mode == 'eq': return 1 if s1 == s2 else 0
            if mode == 'in': return 1 if s1 in s2 else 0
            if mode == 'typo': return 1 if Levenshtein.distance(s1, s2) <= 2 else 0
            return 0

        features['NY3.1'] = check(domain, cop_txt, 'eq')
        features['NY3.2'] = check(cop_txt, base_domain, 'in')
        features['NY3.3'] = check(domain, cop_txt, 'typo')
        features['NY4.1'] = check(subdomain, cop_txt, 'eq')
        features['NY4.2'] = check(cop_txt, subdomain, 'in')
        features['NY4.3'] = check(subdomain, cop_txt, 'typo')
        features['NY5.1'] = check(cop_txt, path, 'in')
        features['NY5.2'] = 1 if cop_txt and cop_txt in path else 0
        features['NY6'] = 1 if (domain in title and cop_txt in title) else 0
        features['Y7'] = 1 if domain and domain in title else 0
        features['Y8'] = body_text.lower().count(domain.lower()) if domain else 0
        features['NY9'] = 1 if subdomain and subdomain in title else 0

        features['NLP_Urgent_Count'] = sum(1 for w in self.urgent_words if w in body_text.lower())

        # features['NT1'] = 0
        # for k in self.tech_mapping.keys():
        #     features[k] = 0

        return features

    def interpret_features(self, features):
        """Phiên dịch vector đặc trưng thành các cảnh báo dễ hiểu."""
        warnings = []
        infos = []

        if features.get('U_Sensitive_Count', 0) > 0:
            warnings.append("🔴 Từ khóa nhạy cảm trong URL: Đường dẫn chứa các từ như 'login', 'secure', 'bank'.")
        
        if features.get('U3', 0) == 1:
            warnings.append("🔴 Sử dụng địa chỉ IP: Trang web dùng IP thay vì tên miền thông thường.")
            
        if features.get('U_Special_Ratio', 0) > 0.15:
            warnings.append("🟡 URL phức tạp: Chứa nhiều ký tự đặc biệt bất thường.")
            
        if features.get('NU4', 0) == 1:
            infos.append("ℹ️ Tên miền ít phổ biến: Không phải đuôi .com, .net, .vn...")

        if features.get('NH2.1', 0) < 50:
            warnings.append("🔴 Nội dung rỗng: Trang web gần như không có nội dung.")
        
        if features.get('H_Suspicious_Form', 0) == 1:
            warnings.append("🔴 Biểu mẫu đáng ngờ: Form gửi dữ liệu đến nguồn không xác định.")
        
        if features.get('H1.1', 0) == 0 and features.get('H1.2', 0) == 0:
            warnings.append("🟡 Trang cô lập: Không có liên kết điều hướng nào.")
            
        if features.get('H_Iframe_Count', 0) > 0:
            infos.append("ℹ️ Sử dụng Iframe: Trang nhúng nội dung từ nguồn khác.")
            
        if features.get('H_Hidden_Count', 0) > 2:
            infos.append("ℹ️ Nội dung ẩn: Có nhiều phần tử bị ẩn trên trang.")

        if features.get('Y1', 0) == 0:
            infos.append("ℹ️ Thiếu thông tin bản quyền: Không tìm thấy Copyright.")
            
        if features.get('NLP_Urgent_Count', 0) > 0:
            warnings.append("🟡 Ngôn ngữ thúc ép: Phát hiện từ ngữ gây áp lực như 'khẩn cấp', 'khóa tài khoản'.")

        return warnings, infos