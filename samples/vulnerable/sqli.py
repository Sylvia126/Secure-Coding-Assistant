def find(cursor):
    name = input()
    cursor.execute("SELECT * FROM users WHERE name = '" + name + "'")
