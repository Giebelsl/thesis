from datetime import datetime, timedelta
import pandas as pd
import bisect

# Helper function that takes 2 timestamps and returns the logs inbetween them
def get_logs_between(list_of_logs, timestamp_early, timestamp_late):
    index_early = bisect.bisect_left(list_of_logs, timestamp_early, key=lambda y: y['time'])
    index_late = bisect.bisect_right(list_of_logs, timestamp_late, key=lambda y: y['time'])
    return list_of_logs[index_early: index_late]

# Helper function that takes a focal time and a variable time before and after and returns all the logs between these times
def get_surrounding_logs(list_of_logs, focal_time, seconds_margin=60):
    time_before = focal_time-timedelta(seconds=seconds_margin)
    time_later = focal_time+timedelta(seconds=seconds_margin)
    return get_logs_between(list_of_logs, time_before, time_later)

# Function that takes a log and checks whether there are any IDS logs surrounding it with fields we know must be equal if an event was also detected in addition to being logged
def find_detection(extracted_log, ids_logs):
    
    surrounding_logs = get_surrounding_logs(ids_logs, extracted_log['time'])

    alerts_found = []
    for item in surrounding_logs:
        if (item):
            if item['type'] == 'Suricata' or item['type'] == 'suricata':
                matching_fields = {'src_ip', 'src_port', 'dest_ip', 'dest_port', 'host', 'uri'}
            elif item['type'] == 'eyeinspect':
                matching_fields = {'src_ip', 'src_port', 'dest_ip', 'dest_port'}
            
            item_values = set(item.values())            
            matching_fields = matching_fields.intersection(set(extracted_log.keys()))
            possible_match = True
            for field in matching_fields:
                if not extracted_log[field] in item_values:
                    possible_match = False
                    break
            
            # If a an event is detected add the detection log to the original log
            if possible_match:
                alerts_found.append(item['alert'])
    
    if alerts_found:
        extracted_log['detection'] = alerts_found 
    return extracted_log

# Function that takes a Citrix log and checks whether there are any logs around it that correspond to the same event
def citrix_combiner(extracted_log, citrix_logs):
    
    surrounding_logs = get_surrounding_logs(citrix_logs, extracted_log['time'])

    extracted_log_fields_set = set(extracted_log.values())

    for item in surrounding_logs:
        
        item_common_fields_set = set(item.values())

        equal_fields = extracted_log_fields_set.intersection(item_common_fields_set)
        if (len(equal_fields) == len(extracted_log_fields_set)
        and extracted_log['id'] != item['id']):
            extracted_log['body'] = item['body']
            return extracted_log
    
    return extracted_log