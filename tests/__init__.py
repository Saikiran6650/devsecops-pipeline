# Makes `tests` a package so `python3 -m unittest discover -t .` can import it.
# The Rego tests under tests/terraform/ are run by `opa test`, not by unittest.
