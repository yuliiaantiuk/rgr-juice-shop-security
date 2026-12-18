import base64, hmac, hashlib, struct, time, sys
secret = sys.argv[1] if len(sys.argv) > 1 else 'IFTXE3SPOEYVURT2MRYGI52TKJ4HC3KH'
key = base64.b32decode(secret + '=' * ((8 - len(secret) % 8) % 8))
counter = int(time.time()) // 30
msg = struct.pack('>Q', counter)
h = hmac.new(key, msg, hashlib.sha1).digest()
o = h[-1] & 0x0F
code = (struct.unpack('>I', h[o:o+4])[0] & 0x7FFFFFFF) % 1000000
print(f'{code:06d}')