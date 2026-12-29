# CTF Writeups

Detailed writeups for web exploitation challenges I designed and authored.

Each writeup covers the full solve path: reconnaissance, vulnerability discovery, exploitation, and flag capture.

## Challenges

| Challenge | Difficulty | Points | Key Techniques |
|-----------|-----------|--------|----------------|
| [Doppelgänger](doppelganger/) | Easy | 100 | Unicode NFKC normalization, account takeover via password reset |
| [Blackout](blackout/) | Medium | 150 | Blind OS command injection, filter bypass (backtick + ${IFS}), OOB exfiltration |
| [Paradox](paradox/) | Hard | 200 | Race condition (non-atomic bonus claim), CSS attribute-selector exfiltration |
| [Valkyrie](valkyrie/) | Insane | 300 | Hop-by-hop header stripping, DOM clobbering, Content-Type upload bypass, RCE |
| [Valkyrie: Odin's Eye](valkyrie-odins-eye/) | Insane | 300 | ORM leak (Sequelize operator injection), boolean oracle extraction |
