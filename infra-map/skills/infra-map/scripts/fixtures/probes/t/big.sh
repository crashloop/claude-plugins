# id: t.big
# about: Prints 400 KB against a 64 KB cap.
# scope: host
# limit: 64

yes 0123456789abcdef0123456789abcde | head -c 409600
