import os

# Tests never call a real model, whatever is installed on the machine running them.
os.environ["SCAMSENSE_PROVIDER"] = "rules"
os.environ["SCAMSENSE_RDAP"] = "0"
