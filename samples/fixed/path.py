import os
name = os.path.basename(input())
data = open(os.path.join("uploads", name)).read()
