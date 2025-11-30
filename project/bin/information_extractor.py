import re
import urllib.parse

def common_field_extractor(log):
    log_id = log['_id']
    log = log['_source']
    output = {
        "time": log['@timestamp'],
        "type": log['type'],
        "id": log_id,
        "src_ip": log['src_ip'] if 'src_ip' in log.keys() else "",
        "src_port": log['src_port'] if 'src_port' in log.keys() else "",
        "dest_ip": log['dest_ip'] if 'dest_ip' in log.keys() else "",
        "dest_port": log['dest_port'] if 'dest_port' in log.keys() else "",
        "geo_ip_int": log['geoip']['ip'] if 'geoip' in log.keys() and 'ip' in log['geoip'].keys() else "",
        "geo_ip_ext": log['geoip_ext']['ip'] if 'geoip_ext' in log.keys() and 'ip' in log['geoip_ext'].keys()else "",
        "host": log['host'] if 'host' in log.keys() else "",
    }
    output = {k: v for k, v in output.items() if v}
    return output

def eyeinspect_extractor(log):
    log_id = log['_id']
    log = log['_source']
    output = {
        "time": log['log']['syslog']['header'],
        "type": log['type'],
        "id": log_id,
        "src_ip": log['source']['ip'] if 'source' in log.keys() and 'ip' in log['source'].keys() else "",
        "src_port": log['source']['port'] if 'source' in log.keys() and 'port' in log['source'].keys() else "",
        "dest_ip": log['destination']['ip'] if 'destination' in log.keys() and 'ip' in log['destination'].keys() else "",
        "dest_port": log['destination']['port'] if 'destination' in log.keys() and 'port' in log['destination'].keys() else "",
        'alert': log['name'] if 'name' in log.keys() else "",
    }
    output = {k: v for k, v in output.items() if v}
    return output

def suricata_extractor(log):
    log = log['_source']
    output = {
        "uri": log['http']['url'] if 'url' in log['http'].keys() else "",
        "user-agent": log['http']['http_user_agent'] if 'http_user_agent' in log['http'].keys() else "",
        "body": log['http']['http_request_body_printable'] if 'http_request_body_printable' in log['http'].keys() else "",
        "request_host": log['http']['hostname'] if 'hostname' in log['http'].keys() else "",
        'alert': log['alert']['signature'] if 'alert' in log.keys() else "",
        'http_method': log['http']['http_method'] if 'http_method' in log['http'].keys() and len(log['http']['http_method']) < 5 else ""
    }
    return output

def p0f_extractor(log):
    log = log['_source']

    regex_result = re.findall(r"[^:]*$", log['raw_sig']) if 'raw_sig' in log.keys() else ""
    regex_result = regex_result[0] if regex_result else ""

    output = {
        "user-agent": regex_result,
    }
    return output

def fatt_extractor(log):
    log = log['_source']

    regex_result = log['fatt_http']['requestFullURI'] if 'requestFullURI' in log['fatt_http'].keys() else ""
    regex_result = re.findall(r"(?<=http://).+?(?=/)", regex_result)
    regex_result = regex_result[0] if regex_result else ""

    output = {
        "uri": log['fatt_http']['requestURI'] if 'requestURI' in log['fatt_http'].keys() else "",
        "user-agent": log['fatt_http']['userAgent'] if 'userAgent' in log['fatt_http'].keys() else "",
        "request_host": regex_result,
        'http_method': log['fatt_http']['requestMethod']
    }
    return output

def ciscoasa_extractor(log):
    log = log['_source']

    regex_result_uri = re.findall(r"(?<= /).*?(?= )", log['payload_printable']) if 'payload_printable' in log.keys() else ""
    regex_result_uri = regex_result_uri[0] if regex_result_uri else ""

    regex_result_method = re.findall(r"\w+(?= )", log['payload_printable']) if 'payload_printable' in log.keys() else ""
    regex_result_method = regex_result_method[0] if regex_result_method and len(regex_result_method[0]) < 5 else ""

    if regex_result_uri:
        output = {
            "uri": regex_result_uri,
            'http_method': regex_result_method
        }
        return output
    else:
        return dict()

def conpot_extractor(log):
    log = log['_source']

    regex_useragent = re.findall(r"(?<=[Uu]ser-[Aa]gent', ').*?(?=\),)", log['request']) if 'request' in log.keys() else ""
    regex_useragent = regex_useragent[0] if regex_useragent else ""

    regex_uri = re.findall(r"(?<=').*?(?=')", log['request']) if 'request' in log.keys() else ""
    regex_uri = regex_uri[0] if regex_uri else ""

    regex_body = re.findall(r"(?<=], b').*?(?='\))", log['request']) if 'request' in log.keys() else ""
    regex_body = regex_body[0] if regex_body else ""

    output = {
        "uri": regex_uri,
        "user-agent": regex_useragent,
        "body": regex_body,
    }
    return output

def tanner_extractor(log):
    log = log['_source']

    output = {
        "uri": log['path'] if 'path' in log.keys() else "",
        "user-agent": log['headers']['user-agent'] if 'user-agent' in log['headers'].keys() else "",
        "request_host": log['headers']['host'] if 'host' in log['headers'].keys() else "",
        "body": log['post_data'][list(log['post_data'].keys())[0]] if 'post_data' in log.keys() and log['post_data'].keys() else "",
        'http_method': log['method']
    }
    return output

def hmi_extractor(log):
    log = log['_source']

    with open('word_lists/HMI_paths.txt', 'r', encoding="UTF-8") as f:
        excluded_paths = f.read()
    excluded_paths = excluded_paths.split('\n')

    if 'requested_path' in log.keys() and log['requested_path'] not in excluded_paths:
        output = {
            "uri": log['requested_path'],
            'http_method': log['method']
        }
        return output
    else:
        return dict()

def citrixhoneypot_extractor(log):

    log = log['_source']

    output = {
        "uri": log['fileinfo.filename'] if 'fileinfo.filename' in log.keys() else "",
        'body': log['payload'] if 'payload' in log.keys() else "",
        'http_method': log['http.http_method']
    }
    return output

def elasticpot_extractor(log):
    log = log['_source']

    output = {
        "uri": log['http.url'] if 'http.url' in log.keys() else "",
        "user-agent": log['http_user_agent'] if 'http_user_agent' in log.keys() else "",
        'http_method': log['request_method']
        
    }
    return output

def ipphoney_extractor(log):
    log = log['_source']

    output = {
        "uri": log['http.url'] if 'http.url' in log.keys() else "",
        "user-agent": log['http_user_agent'] if 'http_user_agent' in log.keys() else "",
        'http_method': log['request_method']
    }
    return output

# Function that can be called on a log (python dict) to extract the fields that may be relevant for it.
def extract_information_from_log(log): 
    
    func_mapper = {
        'Suricata': [common_field_extractor, suricata_extractor ],
        'suricata': [common_field_extractor, suricata_extractor ],
        'P0f': [common_field_extractor, p0f_extractor ],
        'Fatt': [common_field_extractor, fatt_extractor ],
        'Ciscoasa': [common_field_extractor, ciscoasa_extractor ],
        'ConPot': [common_field_extractor, conpot_extractor ],
        'Tanner': [common_field_extractor, tanner_extractor ],
        'HMI': [common_field_extractor, hmi_extractor ],
        'ElasticPot': [common_field_extractor, elasticpot_extractor ],
        'Ipphoney': [common_field_extractor, ipphoney_extractor ],
        'CitrixHoneypot': [common_field_extractor, citrixhoneypot_extractor ],
        'eyeinspect': [eyeinspect_extractor]
    }

    log_type = log['_source']['type']

    output_dict = dict()
    for func in func_mapper[log_type]:
        output = func(log)
        output_dict = output_dict | output
        output_dict = {k: v for k, v in output_dict.items() if v}
    
    if 'uri' in output_dict.keys():
        output_dict['uri'] = urllib.parse.unquote(output_dict['uri'])
    
    return output_dict