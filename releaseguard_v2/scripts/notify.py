"""Optional Slack outbox delivery; retry by rerunning. At-least-once."""
import os,json,urllib.request
from releaseguard.store import db
url=os.environ['RG_SLACK_WEBHOOK']
if not url.startswith('https://hooks.slack.com/services/'): raise ValueError('Expected Slack webhook')
with db() as c:
    for row in c.execute('SELECT * FROM outbox WHERE delivered=0 ORDER BY id').fetchall():
        data=json.loads(row['payload']); text='ReleaseGuard: '+json.dumps(data)
        req=urllib.request.Request(url,data=json.dumps({'text':text}).encode(),headers={'Content-Type':'application/json'})
        with urllib.request.urlopen(req,timeout=10) as r:
            if r.status==200: c.execute('UPDATE outbox SET delivered=1 WHERE id=?',(row['id'],)); c.commit()
