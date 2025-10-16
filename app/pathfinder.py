# vpn_orchestrator/pathfinder.py
from collections import deque

def find_shortest_path(links_data, start_dpid, end_dpid):
    """
    Trouve le chemin le plus court entre deux switches en utilisant l'algorithme BFS.
    
    :param links_data: DonnÃ©es des liens provenant de l'API de Floodlight.
    :param start_dpid: DPID du switch de dÃ©part.
    :param end_dpid: DPID du switch d'arrivÃ©e.
    :return: Une liste de DPIDs reprÃ©sentant le chemin, ou None si aucun chemin n'est trouvÃ©.
    """
    # 1. Construire une carte du rÃ©seau (graphe sous forme de liste d'adjacence)
    topology = {}
    for link in links_data:
        src = link.get('src-switch')
        dst = link.get('dst-switch')
        if src not in topology:
            topology[src] = []
        if dst not in topology:
            topology[dst] = []
        
        # On s'assure que les liens sont bidirectionnels
        if dst not in topology[src]:
            topology[src].append(dst)
        if src not in topology[dst]:
            topology[dst].append(src)

    # 2. Algorithme de recherche en largeur (BFS)
    if start_dpid not in topology or end_dpid not in topology:
        return None # Un des switches n'est pas dans la topologie

    queue = deque([(start_dpid, [start_dpid])]) # (noeud_actuel, chemin_jusqu_ici)
    visited = {start_dpid}

    while queue:
        current_switch, path = queue.popleft()

        if current_switch == end_dpid:
            return path # Chemin trouvÃ© !

        for neighbor in topology.get(current_switch, []):
            if neighbor not in visited:
                visited.add(neighbor)
                new_path = list(path)
                new_path.append(neighbor)
                queue.append((neighbor, new_path))
                
    return None # Aucun chemin trouvÃ©