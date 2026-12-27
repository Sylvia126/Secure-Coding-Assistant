try:
    age = int(input())
    if not 0 < age < 130:
        raise ValueError
except ValueError:
    age = None
