from github import Github
from github import Auth
import shelve
import re
from pprint import pprint

auth = Auth.Token("")
gh = Github(auth=auth)

def sanitize_query(query):
    # Sanitizing the query for things that return errors with the GitHub api
    query = query.replace('\\', ' ')
    query = query.replace('"', ' ')
    query = query.replace("'", " ")
    query = query.replace("+", " ")
    query = query.replace(":/", "/")
    query = query.replace('>', ' ')
    query = query.replace("<", " ")
    query = query.replace(")", " ")
    query = query.replace("(", " ")
    query = query.replace("document.cookie", "document.cooki ")
    query = query.replace("--", " ")
    query = re.sub(r'\.\./(?=[\w])', ".. /", query)
    query = re.sub(r"(?<= ).(?= )", " ", query)
    query = re.sub(r' .$', ' ', query)
    query = re.sub(r' +', ' ', query)
    return query

def gh_query(query:str, exploit_identifier:str ,verbose:bool=False):
    
    # Extremely simple logging functionality 
    if verbose:
        log = re.sub(r'[^ ]*o:[^ ]*', 'REPO', query)
        log = re.sub(r'[^ ]*n:[^ ]*', 'NO REPO', log)
        log = log.replace('OR REPO ', '')
        log = log.replace(' NO REPO', '')
        print('Running query: ', log)

    # check for query result in shelve
    with shelve.open("query_db/query_results") as db:
        if query in db:
            if verbose:
                print('  Found query in DB, returning results...')
            return db[query]
    
    # when query is not cached, run query
    if verbose:
        print('  No DB entry, running query... ')
    query_results = gh.search_code(query)

    # Only process query when a reasonable amount of results is returned
    result_count = query_results.totalCount
    if result_count < 100:
        add_to_db(query, query_results, exploit_identifier, verbose=verbose)
    else:
        if verbose:
            print('  -> Too many results from query', log)
        with shelve.open("query_db/query_results") as db:
            db[query] = "More than 100 results"

    # After caching the query, run the same query to retrieve it from cache
    return gh_query(query, exploit_identifier, verbose=False)

def hashes_to_exploits(hashes, verbose=False):

    # Take a list of file hashes and retrieve the exploit identifiers that were previously found in the file for each hash
    result_exploits = dict()
    for sha in hashes:
        with shelve.open("query_db/hash_cve") as db:

            # If there is less than 3 exploit identifiers in a file return them
            # We discard if there are 3 or more, as in that case we probably did not find a specific exploit, but rather a file aggregating several exploits

            if sha in db and len(db[sha]['exploits']) < 3:
                result_exploits[sha] = db[sha]
                if verbose:
                    print('  ->  ', sha, ' contains ', db[sha])
            elif sha in db and len(db[sha]['exploits']) >= 3:
                if verbose:
                    print('  ->  ', sha, ' contains more than 2 exploits')

    # Check whether the exploit identifier is EDB or CVE

    exploit_type = list(list(result_exploits.values())[0]['exploits'])[0][:3] if result_exploits and list(result_exploits.values())[0]['exploits'] else None
    found_exploits = {repr(i['exploits']) for i in result_exploits.values()}

    # From testing I found that 3 CVE / 2 EDB is about the sweetspot for accuracy of detection
    if not exploit_type:
        return 'Multiple exploits in files or no results'
    elif exploit_type == "CVE":
        if len(found_exploits) <= 3:
            return result_exploits
        else:
            return 'More than 3 CVE in results'
    elif exploit_type == "EDB":
        if len(found_exploits) <= 2:
            return result_exploits
        else:
            return 'More than 2 EDB in results'


def add_to_db(query, query_results, exploit_identifier:str, verbose:bool=False):

    # Take query results and loop over them to fill the hash map cache
    # For every query result store the hash, this way we have a list of file hashes returned by a query
    # For every file hash extract EDB-ID or CVE and store in cache
    sha_set = set()
    for result in query_results:
        sha = result.sha
        r = result.repository.full_name
        p = result.path
        html = result.html_url

        rap = r + '/' + p if r and p else 'UNKNOWN'

        sha_set.add(sha)

        if verbose:
            print('  ->  hash: ', sha)

        with shelve.open("query_db/hash_cve") as db:
            if not sha in db:
                if exploit_identifier == 'cve':
                    db[sha] = {
                        'exploits' : cve_from_file(result.decoded_content, verbose=verbose),
                        'repository_and_path' : {rap},
                        'html' : {html}
                    }
                elif exploit_identifier == 'edb':
                    db[sha] = {
                        'exploits' : edb_from_file(result.name, verbose=verbose),
                        'repository_and_path' : {rap},
                        'html' : {html}                        
                    }
            else:             
                db[sha] = {
                    'exploits' : db[sha]['exploits'],
                    'repository_and_path' : db[sha]['repository_and_path'].union({rap}),
                    'html' : db[sha]['html'].union({html})
                }

    with shelve.open("query_db/query_results") as db:
        db[query] = sha_set

# Extract CVE numbers from file contents
def cve_from_file(file_contents, verbose:bool=False):
    cve_numbers = re.findall(r"[cC][vV][eE]-[0-9]{4}-[0-9]+", str(file_contents))
    cve_numbers = [s.upper() for s in cve_numbers]
    cve_numbers = set(cve_numbers)

    if verbose:
        print('      found new CVE in hash: ', cve_numbers)
        
    return cve_numbers

# Extract EDB-ID from file name
def edb_from_file(file_name, verbose:bool=False):

    edb_numbers = re.findall(r"[0-9]+(?=\.)", str(file_name))
    edb_numbers = ['EDB-ID:' + str(s) for s in edb_numbers]
    edb_numbers = set(edb_numbers)
    
    if verbose:
        print('      found new EDB in hash: ', edb_numbers)
        
    return edb_numbers

# Main function of this file that is actually called from the outside
# Takes a query to github, which exploit we're interested in (EDB, CVE) and whether to print basic logging
def query_to_exploits(query:str, exploit_identifier:str, verbose:bool=False):
    
    query = sanitize_query(query)

    query_results = gh_query(query, exploit_identifier, verbose=verbose)

    if query_results != "More than 100 results":
        identified_exploits = hashes_to_exploits(query_results, verbose=verbose)
        print(identified_exploits)
    else:
        identified_exploits = "More than 100 results"
    
    if isinstance(identified_exploits, dict):
        if verbose:
            print('  Exploits found: ', identified_exploits)
        return identified_exploits
    
    if verbose:
        print("  Query had 0 or more than 100 results")
