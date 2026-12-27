# CTF Writeups

Detailed writeups for web exploitation challenges I designed and authored.

Each writeup covers the full solve path: reconnaissance, vulnerability discovery, exploitation, and flag capture.

## Challenges

| Challenge | Difficulty | Points | Key Techniques |
|-----------|-----------|--------|----------------|
| [Doppelgänger](web/doppelganger/) | Easy | 100 | Unicode NFKC normalization, account takeover via password reset |
| [Blackout](web/blackout/) | Medium | 150 | Blind OS command injection, filter bypass (backtick + ${IFS}), OOB exfiltration |
| [Paradox](web/paradox/) | Hard | 200 | Race condition (non-atomic bonus claim), CSS attribute-selector exfiltration |
