# WebGuard Subdomain Permutation & Mutation Engine (Altdns Heuristics)
# Generates contextual word variations and mutations based on discovered active hostnames

MUTATION_WORDS = [
    "dev", "devel", "development", "stage", "staging", "test", "testing",
    "qa", "uat", "prod", "production", "internal", "corp", "api", "v1", "v2",
    "admin", "portal", "secure", "edge", "gw", "gateway", "beta", "demo"
]

DELIMITERS = ["-", ""]

def generate_subdomain_mutations(discovered_subdomains, root_domain, max_mutations=250):
    """
    Analyzes discovered active subdomain prefixes and generates mutation permutations.
    Example: 'api.target.com' -> ['api-dev.target.com', 'dev-api.target.com', 'api1.target.com']
    Returns: list of mutated hostname candidates.
    """
    clean_root = root_domain.strip().lower()
    discovered_prefixes = set()

    for item in discovered_subdomains:
        sub = item if isinstance(item, str) else item.get("subdomain", "")
        sub = sub.strip().lower()
        if sub.endswith("." + clean_root):
            prefix = sub[:-(len(clean_root) + 1)]
            # Split by dots or hyphens
            for part in prefix.replace(".", "-").split("-"):
                if part and len(part) >= 2 and not part.isdigit():
                    discovered_prefixes.add(part)
            discovered_prefixes.add(prefix)

    # If no prefixes were found, seed with common defaults
    if not discovered_prefixes:
        discovered_prefixes = {"api", "dev", "app", "admin", "stage", "portal"}

    mutated_candidates = set()

    for prefix in discovered_prefixes:
        for word in MUTATION_WORDS:
            if word == prefix:
                continue

            for delim in DELIMITERS:
                # 1. Prefix mutation (e.g. dev-api)
                cand1 = f"{word}{delim}{prefix}.{clean_root}"
                mutated_candidates.add(cand1)

                # 2. Suffix mutation (e.g. api-dev)
                cand2 = f"{prefix}{delim}{word}.{clean_root}"
                mutated_candidates.add(cand2)

        # 3. Numeric increments (e.g. api1, api2)
        for num in ["1", "2", "01"]:
            mutated_candidates.add(f"{prefix}{num}.{clean_root}")
            mutated_candidates.add(f"{prefix}-{num}.{clean_root}")

        if len(mutated_candidates) >= max_mutations:
            break

    # Exclude already discovered names
    existing = {s if isinstance(s, str) else s.get("subdomain", "") for s in discovered_subdomains}
    results = [c for c in mutated_candidates if c not in existing]

    return sorted(results)[:max_mutations]

