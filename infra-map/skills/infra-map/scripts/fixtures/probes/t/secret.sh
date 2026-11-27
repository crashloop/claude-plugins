# id: t.secret
# about: Prints a planted password and a line holding a 1 MB word.
# scope: host
# limit: 2048

echo 'mysql -uroot -pPLANTED_ONE_1x9'
yes x | head -c 2097152 | tr -d '\n'
echo
