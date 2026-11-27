# id: t.secret
# about: Prints a planted password and a line holding a 1 MB word.
# scope: host

echo 'mysql -uroot -pPLANTED_ONE_1x9'
head -c 1048576 /dev/zero | tr '\0' x
echo
