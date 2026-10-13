#!/usr/bin/env python3
"""Create/update the versioned CtrlSignal playlists through Grafana's API."""
import argparse
import json
from pathlib import Path
import urllib.error
import urllib.request

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('--url', default='https://grafana.lan')
parser.add_argument('--token-file', required=True, type=Path)
args = parser.parse_args()
headers = {'Authorization': 'Bearer ' + args.token_file.read_text().strip(), 'Content-Type': 'application/json'}
directory = Path(__file__).resolve().parents[1] / 'deploy/grafana'
playlists = json.loads((directory / 'playlists.json').read_text())
endpoint = args.url.rstrip('/') + '/apis/playlist.grafana.app/v1/namespaces/default/playlists'
for playlist in playlists:
    for item in playlist['spec']['items']:
        assert item['type'] == 'dashboard_by_uid'
        assert (directory / (item['value'] + '.json')).is_file(), item
    name = playlist['metadata']['name']
    try:
        with urllib.request.urlopen(urllib.request.Request(endpoint + '/' + name, headers=headers), timeout=20) as response:
            previous = json.load(response)
        playlist['metadata']['resourceVersion'] = previous['metadata']['resourceVersion']
        method, url = 'PUT', endpoint + '/' + name
    except urllib.error.HTTPError as error:
        if error.code != 404:
            raise
        method, url = 'POST', endpoint
    request = urllib.request.Request(url, data=json.dumps(playlist).encode(), headers=headers, method=method)
    with urllib.request.urlopen(request, timeout=20) as response:
        saved = json.load(response)
    assert saved['spec'] == playlist['spec'], 'Grafana returned a different playlist'
    print(saved['metadata']['name'], saved['spec']['title'])
