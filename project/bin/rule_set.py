from bin.detection_rule import Detection_rule
import pandas as pd
import re

class Rule_set:
    def __init__(self, exploit_df):
        
        self.rules = dict()
        for exploit_row in exploit_df.itertuples():
            self.rules[exploit_row.index] = Detection_rule(exploit_row)

    def rule_df(self):
        #cleaned = [rule.clean_con(rule.condense_rule(rule.uris)) for rule in self.rules.values()]
        #cleaned = [x.keys() if x else None for x in cleaned]
        poi = [rule.uris for rule in self.rules.values()]
        rule_parts = [rule.to_suricata()[0] for rule in self.rules.values()]
        rule_parts = [re.findall('".+?"', part)[2:] for part in rule_parts]
        return pd.DataFrame( { 'poi': poi , 'rule_parts' : rule_parts} , index=[rule.exploit_id for rule in self.rules.values()])
