# simple approach, look for ip manually if the number of attempt is obvious
grep -i "Failed password" ./auth.log

# grep the ip and count
grep -i "Failed password" ./auth.log | grep -oE '[0-9]{1,3}(\.[0-9]{1,3}){3}' | sort | uniq -c | sort -rn

# Flags explained:
# grep -i   case-insensitive
# grep -o   only-matching: print just the part of the line that matched, not the whole line
# grep -E   extended regex
#
# Regex '[0-9]{1,3}(\.[0-9]{1,3}){3}':
#   [0-9]{1,3}      1 to 3 digits (one octet, e.g. 10)
#   (\.[0-9]{1,3})  a literal dot followed by another octet (e.g. .42)
#   {3}             repeat that group 3 times, giving 4 octets in total: 10.42.8.12
#
# sort      group identical IPs next to each other (uniq only merges adjacent lines)
# uniq -c   collapse duplicate lines and prefix each with its count
# sort -r   reverse order, biggest first
# sort -n   numeric sort: compare as numbers, so 10 > 9 (not as text)
