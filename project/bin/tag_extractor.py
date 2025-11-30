import re
from bin.db_helper import query_to_exploits

# Helper function that adds a query
# A query consists of an exploit URI, a regex to extract part of the exploit URI and a list of strings to replace after the regex is extracted.
def add_query(uri, regex, replace=None) -> str:
    query = re.findall(regex, uri)
    if query:
        query = query[0] if len(query) == 1 else query
        if isinstance(query, list):
            query = ' '.join(query)
        
        if replace:
            for replace_value in replace:
                query = query.replace(replace_value, ' ')

        return query

# Queries that are matched with known PoC repos
def extract_cve_queries(uri):

    # Remove proxy part of HTTP proxy requests
    uri = re.sub(r"^[a-zA-Z]{4,5}:\/\/", "", uri)
    uri = re.sub(r"^[^/]*", "", uri)

    query_list = []

    # full path and 3th query var
    query_list.append(
        add_query(
            uri,
            r'^.*\?.*?=.*?&.*?=.*?&.*?='
        )
    )

    # full path and 2nd query var
    query_list.append(
        add_query(
            uri,
            r'^.*\?.*?=.*?&.*?='
        )
    )
    
    # full path and 1st query var
    query_list.append(
        add_query(
            uri,
            r'^.*\?.*?=' #[a-z.]+'
        )
    )

    # filename 2 query var
    query_list.append(
        add_query(
            uri,
            r'[^/]*\?.*?=.*?&.*?=[\w]+',
            ['?', '&']
        )
    )

    # only 2 query var
    query_list.append(
        add_query(
            uri,
            r'\?.*?=.*?&.*?=[\w]+'
        )
    )

    # all alphanum start of string
    query_list.append(
        add_query(
            uri,
            r'^[\w./?=:-]+',
            ['=']
        )
    )

    # Last 3 folders
    query_list.append(
        add_query(
            uri,
            r'/[^/]+/[^/]+/[^/]+$'
        )
    )

    # all alphanum 
    query_list.append(
        add_query(
            uri,
            r'[\w./?=:~-]{0,9}',
        )
    )

    # everything except first folder
    query_list.append(
        add_query(
            uri,
            r'^.*(/.*/.*)',
        )
    )



    return query_list

# Queries that are matched with known EDB repo
def extract_edb_queries(uri):

    # Remove proxy part of HTTP proxy requests  
    uri = re.sub(r"^[a-zA-Z]{4,5}:\/\/", "", uri)
    uri = re.sub(r"^[^/]*", "", uri)

    query_list = []

    # Text longer than 4 chars
    query_list.append(
        add_query(
            uri,
            r"[0-9a-z.~/;]{4,}",
            ['../']
        )
    )

    # filename and query vars
    query_list.append(
        add_query(
            uri,
            r"(?<=[?&]).*?=",
        )
    )

    return query_list

# Queries that are run against the whole of GitHub
def extract_norepo_queries(uri):

    # Remove proxy part of HTTP proxy requests    
    uri = re.sub(r"^[a-zA-Z]{4,5}:\/\/", "", uri)
    uri = re.sub(r"^[^/]*", "", uri)

    query_list = []

    # entire uri
    query_list.append(
        add_query(
            uri,
            r"^.*$",
        )
    )

    # everything untill last =
    query_list.append(
        add_query(
            uri,
            r"^.*=",
        )
    )

    return query_list

def find_cve(exploit_dict:dict):
    
    # CVE first
    query_list_cve = extract_cve_queries(exploit_dict['uri'])

    if query_list_cve:
        print('Possible CVE repo queries: ', query_list_cve)

        repos = [
            "CVEProject/cvelistV5",
            "CVEProject/cvelist",
            "trickest/cve",
            "nomi-sec/PoC-in-GitHub",
            "nomi-sec/NVD-Database",
            "rapid7/metasploit-framework",
            "CVEDB/Poc-Git",
            "vulhub/vulhub",
            "zeroChen00/vulnerability_database",
            "k8gege/K8tools",
            "ExpLangcn/NucleiTP",
            "1N3/Sn1per",
            "projectdiscovery/nuclei-templates",
            "GhostTroops/scan4all",
            "helloexp/0day",
            "LiuCan01/cve-list-pro",
            "luck-ying/Library-POC",
            "gobysec/GobyVuls",
        ]

        repos_str = "repo:" + " OR repo:".join(repos)

        for i, query in enumerate(query_list_cve):
            if query and len(query) > 6 and any(symbol.isalnum() for symbol in query):

                # Combine query extracted from URI with the repositories to look through
                full_query = repos_str + ' cve- ' + query[:256]

                cve_set = query_to_exploits(full_query, 'cve', verbose=True)

                if cve_set and cve_set != {"More than 100 query results"} and cve_set != {'More than 3 cve in results'}:
                    exploit_dict['cve'] = cve_set
                    exploit_dict['query'] = str(i) + " CVE REPOS " + query
                    return exploit_dict

    '''
    # Exploit DB next
    query_list_edb = extract_edb_queries(exploit_dict['uri'])
    print('Possible EDB repo queries: ', query_list_edb)

    if query_list_edb:    
        for i, query in enumerate(query_list_edb):
            if query and len(query) > 6 and any(symbol.isalnum() for symbol in query):

                # Combine query extracted from URI with the repositories to look through
                full_query = 'repo:Doctype02/exploitdb ' + query[:256]

                edb_set = query_to_exploits(full_query, 'edb', verbose=True)

                if edb_set and edb_set != {"More than 100 query results"} and edb_set != {'More than 5 cve results'}:
                    exploit_dict['cve'] = edb_set
                    exploit_dict['query'] = str(i) + " EDB REPOS " + query
                    return exploit_dict
                
    
    # No repos last
    query_list_norepo = extract_norepo_queries(exploit_dict['uri'])
    print('Possible no repo queries: ',query_list_norepo)

    if query_list_norepo:    

        exclude_extensions = [
            "txt",
            "md",
            "ndjson",
            "html",
            "log",
            "csv",
        ]

        exclude_str = "-extension:" + " -extension:".join(exclude_extensions)

        for i, query in enumerate(query_list_norepo):
            if query and len(query) > 6 and any(symbol.isalnum() for symbol in query):

                # Combine query extracted from URI file extensions to exclude
                # These file extensions are excluded because they're often log files that list many exploits, resulting in inaccurate results
                full_query = exclude_str + ' cve- ' + query[:256]                

                norepo_set = query_to_exploits(full_query, 'cve', verbose=True)

                if norepo_set and norepo_set != {"More than 100 query results"} and norepo_set != {'More than 5 cve results'}:
                    exploit_dict['cve'] = norepo_set
                    exploit_dict['query'] = str(i) + " NO REPOS " + query
                    return exploit_dict
    '''
            
    return exploit_dict

