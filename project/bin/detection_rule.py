import re
import urllib.parse
import json
from datetime import date

class Detection_rule:

    def __init__(self, exploit_row):
        
        self.exploit_id = exploit_row.Index[0]
        self.http_method = exploit_row.Index[1]
        self.uris = []
        for uri in exploit_row.uri:
            self.update_rule(uri)
        
        self.poc_html = exploit_row.poc_html
        self.poc_query = exploit_row.poc_query
    
    def __str__(self):
        print(self.exploit_id)
        for nested in self.nested_poi:
            print('  ' + str(nested))
        print('')

        condensed = self.condense_rule()
        if condensed:
            string = ' AND '.join(condensed) + '\n'
            return string
        else:
            return 'RULE COULD NOT BE CONDENSED\n'

    def update_rule(self, uri):
        uri = urllib.parse.unquote(uri)
        uri = uri.lower()
        self.uris.append(uri)

    def disect_uri(self, uri):
        # Takes uri as input and returns path, [qvar1 , ...] as output
        # qvar list is empty when there are no qvars

        if uri[:4] == 'http':
            uri = re.sub('^http://[\d.:]{8,20}(?=/)', '', uri)
        
        if uri[:4] == 'http':
            uri = uri.replace('http:/', '')

        # No qvars means full uri is path
        if not '?' in uri:
            return uri, []

        # use path if its len is longer than 1
        path = re.findall(r'^[^?]*(?=\?)', uri)
        if len(path[0]) <= 1:
            path = ''
        else:
            path = path[0]
        
        # use all qvars
        uri = re.sub(r'^[^?]*\?', '', uri)
        qvars = uri.split('&')
        qvars = [q for q in qvars if q]
        
        return path, qvars
    
    def condense_paths(self, paths):
        # returns 2 lists, 
        # if first list is empty, no path could be condensed
        # if second list is empty no conflicting paths remain
        # if both lists are empty there are no paths 

        # no paths means no path should be returned
        if all(len(path) == 0 for path in paths):
            return [], []
        
        # if there is an empty path using the other paths would break the rule
        # for consistency this returns a nested list of folder names instead of full paths
        if any(len(path) == 0 for path in paths):
            nested_folders = [re.findall('/[^/]+', path) if isinstance(path, str) and re.findall('/[^/]+', path) else [] for path in paths]
            return [], nested_folders

        # if one path is substring off all others (equal also counts, len 1 also counts) return it
        for path in paths:
            if all(path in x for x in paths):
                return [path], []
            
        # see which folder are in all uris
        nested_folders = [re.findall('/[^/]+', path) for path in paths]
        folders_present_in_all = []
        for folder_name in nested_folders[0]:
            if all(folder_name in folders for folders in nested_folders):
                folders_present_in_all.append(folder_name)

        # try piece folders together where possible
        paths_present_in_all = []
        for i in range(len(folders_present_in_all)):
            for j in range(len(folders_present_in_all)):
                j = None if j == 0 else -j
                possible_path = ''.join(folders_present_in_all[i:j])
                if all(possible_path in path for path in paths) and not any(possible_path in n for n in paths_present_in_all):
                    paths_present_in_all.append(possible_path)
                    break
        
        # everything that is not yet pieced toghether 
        different = [[folder for folder in folders if not any(folder in path for path in paths_present_in_all)] for folders in nested_folders]

        return paths_present_in_all, different
    
    def condense_nested_qvars(self, nested_qvars):
        # returns 2 nested lists
        # if first list is empty, no qvars could be condensed
        # if second list is empty no conflicting qvars remain
        # if both lists are empty there are no qvars 

        # if there are no qvars nothing should be returned
        if all(len(qvars) == 0 for qvars in nested_qvars):
            return [], []
        
        # if there is an empty qvars, using the others would break the rule
        if any(len(qvars) == 0 for qvars in nested_qvars):
            return [], nested_qvars
        
        # create a nested list of qvars with the same name (this includes qvars that also have the same value)
        get_qvar_names = lambda qvars: [re.findall('^.+?=', qvar)[0] if re.findall('^.+?=', qvar) else qvar for qvar in qvars]
        nested_qvars_only_names = [get_qvar_names(qvars) for qvars in nested_qvars]
        qvars_only_names_set = [set(only_names) for only_names in nested_qvars_only_names]
        common_qvar_names = set.intersection(*qvars_only_names_set)
        common_qvars = []
        for qvar_name in common_qvar_names:
            output = []
            for nested in nested_qvars:
                for qvar in nested:
                    if qvar_name in qvar and qvar_name == qvar[:len(qvar_name)]:
                        output.append(qvar)
            common_qvars.append(output)
        
        # create nested list for differnt qvars
        different_qvars = []
        for nested in nested_qvars:
            output = []
            for qvar in nested:
                if not qvar in sum(common_qvars, []):
                    output.append(qvar)
            different_qvars.append(output)
        if not sum(different_qvars, []):
            different_qvars = []
        
        return common_qvars, different_qvars
    
    def condense_rule(self, uris):
        """
        Returns a dict with the following shape:
            'common_path'    : [path1, path2, ... ]
            'different_path'  : [[/folder1, /folder2, ... ], [/folderX, /folderY, ... ], ... ]
            'common_qvars'     : [[qvar1=abc, qvar1=abc, ... ], [qvar2=abc, qvar2=123, ... ], ... ]]
            'different_qvars'   : [[qvar1=123, qvar2=abc, ... ], [diff1=xyz, diff2=klm, ... ], ... ]]
        """

        if len(uris) == 1:
            path, qvars = self.disect_uri(uris[0])
            return_value = {
                'common_path'    : [path] if path else [],
                'different_path' : [],
                'common_qvars'   : [[qvar] for qvar in qvars],
                'different_qvars': []
            }
            return return_value

        paths = []
        nested_qvars = []

        for uri in uris:
            path, qvars = self.disect_uri(uri)
            paths.append(path)
            nested_qvars.append(qvars)

        common_path, different_path = self.condense_paths(paths)
        common_qvars, different_qvars = self.condense_nested_qvars(nested_qvars)

        return_value = {
            'common_path'    : common_path,
            'different_path' : different_path,
            'common_qvars'   : common_qvars,
            'different_qvars': different_qvars
        }

        return return_value

    def print_part(self, categories, part, new_part, verbose_cat):
        if (
            (verbose_cat in categories and len(categories) == 1) or 
            (verbose_cat == 'unknown' and verbose_cat in categories) or
            (verbose_cat == 'multiple' and len(categories) > 1)
        ):
            #if not ( any('<' in p for p in part) and any('>' in p for p in part) ):
            #if not ( any( '/.' in p for p in part) or any( '..' in p for p in part)):
            #if any( 'etc/passwd' in p for p in part)
            if True:
                print(self.exploit_id[0], ' - ', self.uris)
                print('\t', categories, repr(part))
                print('\t', '\t', repr(new_part))
                print()

    def clean_traversal(self, path):
        before = re.findall('^.*?(?=\.\.)', path)
        after = re.findall('^.*?(?=\.\.)', path[::-1])
        after = [a[::-1] for a in after if a] 
        traversal_part = path
        if before:
            before = before[0]
            traversal_part = traversal_part[len(before):]
        if after:
            after = after[0]
            traversal_part = traversal_part[:-len(after)]
        if '..' in traversal_part and len( traversal_part) >= 4:
            traversal_part = re.findall('\.\..+?(?=..)', traversal_part)[0]

        # recombine separate pieces where needed
        traversal_part = [None, traversal_part, None]
        if len(before) > 1 and before not in traversal_part[1] and before[::-1] not in traversal_part[1]:
            traversal_part[0] = before
        if len(after) > 1 and after not in traversal_part[1] and after[::-1] not in traversal_part[1]:
            traversal_part[2] = after
        traversal_part = [c for c in traversal_part if c]

        return traversal_part

    def clean_path(self, path:str, categories):
        "outputs a list of strings to be used in rule"

        if 'unknown' in categories:
            return ['UNKNOWN ENCOUNTERED']

        if len(categories) == 0:
            return [path]

        if len(categories) == 1:
            category = categories[0]

            if category == 'xss':
                cleaned_path = re.split('<.*>', path)
                cleaned_path = [x for x in cleaned_path if x and len(x) > 1 ]
                return cleaned_path
            
            if category == 'file_inclusion':
                # clean common file names
                cleaned_path = path.replace('etc/passwd', '')
                cleaned_path = re.sub(r'/?[c:\\]*windows[\\/]{0,4}win.ini', '', cleaned_path)
                
                cleaned_path = self.clean_traversal(cleaned_path)
                
                return cleaned_path

            # the other categories dont need special handling             
        
        if len(categories) > 1:
            'There are none, but this would be where multiple categories in path should be handled'

        return [path]
    
    def clean_qvar(self, qvar:list, categories):
        """
        input is a list of all occurances of a qvar (len list if always > 0)
        """

        if 'unknown' in categories:
            return ['UNKNOWN ENCOUNTERED']
        
        if len(qvar) > 1:
            shortest = min(qvar, key=len)
            equal = ''
            for i, c in enumerate(shortest):
                if all( q[i] == c for q in qvar):
                    equal += c
                else:
                    break
            qvar = equal
        else:
            qvar = qvar[0]
        
        if len(categories) == 0:
            return [qvar]
        
        if len(categories) == 1:
            category = categories[0]

            if category == 'xss':

                if '<' in qvar and '>' in qvar:
                    cleaned_qvar = re.split('<[^/y].+>', qvar)
                    cleaned_qvar = [c for c in cleaned_qvar if c]
                else:
                    cleaned_qvar = re.split('[\w:]+\(.*\)', qvar)
                    cleaned_qvar = [c for c in cleaned_qvar if c]

                return cleaned_qvar

            if category == 'file_inclusion':

                illegals_regex = [
                    '/?passwd',
                    '/etc',
                    'c:/',
                    r'[/\\]*windows',
                    r'[/\\]*win.ini',
                    '/?wp-config.php'
                ] 

                qvar_name = re.findall('^.*?=', qvar)
                cleaned_qvar = [re.sub('^.*?=', '', qvar)]

                for regex in illegals_regex:
                    cleaned_qvar = [re.split(regex, c) for c in cleaned_qvar]
                    cleaned_qvar = sum(cleaned_qvar, [])
                    cleaned_qvar = [c for c in cleaned_qvar if c and c != '/']

                cleaned_qvar = [self.clean_traversal(string) if '/.' in string or '..' in string else [string] for string in cleaned_qvar]
                cleaned_qvar = sum(cleaned_qvar, [])

                cleaned_qvar = list(dict.fromkeys(cleaned_qvar))

                if qvar_name:
                    cleaned_qvar = qvar_name + cleaned_qvar
                return cleaned_qvar

            if category == 'sql':
                cleaned_qvar = re.findall('^.*?=', qvar)
                return cleaned_qvar

            if category == 'relays':
                cleaned_qvar = re.findall('^.*?=[^\w[]*', qvar)
                return cleaned_qvar
            
        if len(categories) > 1:
            qvar_name = re.findall('^.*?=', qvar)
            return qvar_name

    def part_to_suricata(self, parts:list):
        if len(parts) == 1:
            rule_part = self.suricata_escape(parts[0])
            rule_part = f'content:"{rule_part}"; nocase;'
            return rule_part
        
        if len(parts) > 1:
            rule_parts = [self.part_to_suricata([part]) for part in parts]
            rule_part = rule_parts[0] + ' ' + ' '.join( part + ' within:100;' for part in rule_parts[1:] )
            return rule_part
        
        return ''

    def suricata_escape(self, string):
        string = string.replace('|', '|7C|')
        string = string.replace('"', '|22|')
        string = string.replace(';', '|3B|')
        string = string.replace(':', '|3A|')
        string = string.replace('\\', '|5C|')
        string = string.replace('\x00', '|00|')
        string = string.replace('\n', '|0A|')
        string = string.replace('\r', '|0D|')
        return string

    def clean_con(self, condensed_rule, verbose_part='', verbose_cat=''):
        """
        outputs a list of strings to be used for the rule
        stuff that should be orred THINKS ABOUT IT
        probably list
        """

        with open('word_lists/rule_illegal.json', 'r') as file:
            illegal_dict = json.load(file)

        string_to_illegal_categories = lambda string: [ illegal_key for illegal_key, illegal_strings in illegal_dict.items() if any( illegal_string in string for illegal_string in illegal_strings)]

        rule_parts_path = ''
        for path in condensed_rule['common_path']:
            categories =  string_to_illegal_categories(path)
            cleaned_path = self.clean_path(path, categories)
            rule_parts_path = self.part_to_suricata(cleaned_path)
            if verbose_part == 'path':
                self.print_part(categories, path, cleaned_path, verbose_cat)
            

        rule_parts_qvars = ''
        for qvar in condensed_rule['common_qvars']:
            categories = list(set( sum( [string_to_illegal_categories(q) for q in qvar] , [] )))
            cleaned_qvar = self.clean_qvar(qvar, categories)
            cleaned_qvar = self.part_to_suricata(cleaned_qvar)
            rule_parts_qvars += cleaned_qvar
            if verbose_part == 'qvar':
                self.print_part(categories, qvar, cleaned_qvar, verbose_cat)
        
        return rule_parts_path, rule_parts_qvars
    
    def pcre_escape(self, string:str):
        string = string.replace('\\', r'\\')
        string = string.replace(';', r'\;')
        string = string.replace('"', r'\"')
        string = string.replace('/', r'\/')
        return string
    
    def to_pcre(self, string_list):
        string_list = [self.pcre_escape(string) for string in string_list]
        string_list = list(set(string_list))
        return '/' + '|'.join(string_list) + '/'
           
    def to_suricata(self):

        condensed = self.condense_rule(self.uris)
        path_part, qvar_part = self.clean_con(condensed)
        sticky = 'http.uri.raw; url_decode;' if not '+' in path_part+qvar_part else 'http.uri;'

        if not (path_part or qvar_part) or len(''.join(s.replace('"', '') for s in re.findall('".+?"', path_part+qvar_part))) < 13:
            return 'RULE WAS NOT GENERATED'
        
        nets = {'$EXTERNAL_NET any -> $HOME_NET any': ['[External to Internal]', 'T1190'], 
                '$HOME_NET any -> $EXTERNAL_NET any': ['[Internal to External]', 'T1210'], 
                '$HOME_NET any -> $HOME_NET any' : ['[Internal to Internal]', 'T1584.006' ]
        }
        
        ret = []
        for net in nets.keys():           
            msg = f'msg: "RESEARCH EXPERIMENT LG {nets[net][0]} Exploit attempt of {self.exploit_id}.";'
            flow = 'flow:to_server,established;'
            http_method = f'http.method; content:"{self.http_method}";'
            sid = 'sid:###;'
            gid = 'gid:1;'
            rev = 'rev:1;'
            classtype = 'classtype:web-application-attack;'
            target = 'target:dest_ip;'
            cve_links = '; '.join([f'reference:cve,{x}' for x in eval(self.exploit_id)]) + ';'
            poc_links = self.poc_html[:3] if len(self.poc_html) > 3 else self.poc_html
            poc_links = [ link.replace('https://', '') for link in poc_links]
            poc_links = '; '.join([f'reference:url,{link}' for link in poc_links]) + ';'
            meta_data = f'metadata: created_at {date.today()}, mitre_technique_id {nets[net][1]};'

            alert = f'alert http {net} ({msg} {flow} {http_method} {sticky} {path_part} {qvar_part} {classtype} {sid} {rev} {gid} {target} {cve_links} {poc_links} {meta_data})' 
            ret.append(alert)
        return ret

