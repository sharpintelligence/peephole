from acme_example_glob import glob
from acme_example_match import match


def parcels(pattern, names):
    return [name for name in glob(names) if match(pattern, name)]
