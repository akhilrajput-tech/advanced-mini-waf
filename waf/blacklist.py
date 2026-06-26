from config import BLACKLISTED_IPS

def is_blacklisted(ip):

    return ip in BLACKLISTED_IPS