# favicon hash generator

# Usage
```bash
# Generate from file
❯ python main.py -f ./favicon.ico

Source: favicon.ico
raw_md5: 5337074698c608f4996d7f6ac571dbb9
VT query: url.favicon.raw_md5:5337074698c608f4996d7f6ac571dbb9
favicon hash (mmh3): -1730094997
Shodan query: http.favicon.hash:-1730094997
FOFA query: icon_hash="-1730094997"

# Generate from url
❯ python main.py -url https://www.yahoo.co.jp/

Source: https://s.yimg.jp/c/icon/s/bsc/2.0/favicon.ico
raw_md5: 5337074698c608f4996d7f6ac571dbb9
VT query: url.favicon.raw_md5:5337074698c608f4996d7f6ac571dbb9
favicon hash (mmh3): -1730094997
Shodan query: http.favicon.hash:-1730094997
FOFA query: icon_hash="-1730094997"
```
