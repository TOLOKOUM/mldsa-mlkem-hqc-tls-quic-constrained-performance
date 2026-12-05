#!/usr/bin/env python3
import sys
p = sys.argv[1]
s = open(p, encoding="utf-8").read()
def sub(s, old, new):
    if s.count(old) != 1:
        sys.exit("ancre introuvable/non unique : " + old[:60])
    return s.replace(old, new)
s = sub(s, "    flow = os.path.basename(pcap)\n", "    flow = pcap\n")
s = sub(s, '            kl = a.keylog or (os.path.splitext(p)[0] + "_sslkeys.log")\n',
'''            kl = a.keylog
            if not kl:
                import glob
                cand = sorted(glob.glob(os.path.join(os.path.dirname(p), "sslkeys*.log"))) \\
                       + [os.path.splitext(p)[0] + "_sslkeys.log"]
                kl = next((c for c in cand if os.path.exists(c)), cand[-1])
''')
s = sub(s, '        print("%s: Bc=%d', '        print("%s\\n    Bc=%d')
s = sub(s, "% (r[\"flow\"][-45:], r[\"Bc_before_validation\"]", "% (r[\"flow\"].split(\"quic/single/\")[-1], r[\"Bc_before_validation\"]")
open(p, "w", encoding="utf-8").write(s)
print("patch OK")
