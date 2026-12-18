"""Convert Splunk Attack Data XmlWinEventLog files (one <Event> per line) to flat JSON lines for Hayabusa -J.

Usage:
    python convert_splunk_to_hayabusa_json.py <input.log> <output.json>

Field values are copied unchanged; only the layout changes (System fields and EventData fields at the top level,
with the event time in @timestamp so Hayabusa reads it).
Then label with:
    hayabusa dfir-timeline -d <folder with output.json> -J -o out.csv -w -q -C -U -p verbose
"""
import json
import sys
import xml.etree.ElementTree as ET

NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"
src, dst = sys.argv[1], sys.argv[2]
n = 0
with open(src, encoding="utf-8", errors="replace") as fh, open(dst, "w") as out:
    for line in fh:
        line = line.strip()
        if not line.startswith("<Event"):
            continue
        e = ET.fromstring(line)
        s = e.find(NS + "System")
        get = lambda tag: s.find(NS + tag)
        ts = get("TimeCreated").attrib.get("SystemTime")
        rec = {"@timestamp": ts, "EventTime": ts, "Channel": get("Channel").text,
               "EventID": int(get("EventID").text), "Hostname": get("Computer").text,
               "SourceName": get("Provider").attrib.get("Name"), "RecordNumber": int(get("EventRecordID").text)}
        ed = e.find(NS + "EventData")
        if ed is not None:
            for c in ed:
                rec[c.attrib.get("Name", "Data")] = c.text
        out.write(json.dumps(rec) + "\n")
        n += 1
print(f"{n} events written to {dst}")
