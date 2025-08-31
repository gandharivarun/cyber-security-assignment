import os
from flask import Flask, request, render_template_string
from detector.features import extract_features_from_bytes
from detector.rules import classify_by_rules

app = Flask(__name__)

INDEX_HTML = """
<!doctype html>
<title>Email Spoof Detector</title>
<h2>Upload a .eml file</h2>
<form method=post enctype=multipart/form-data>
  <input type=file name=emailfile>
  <input type=submit value=Analyze>
</form>
"""

RESULT_HTML = """
<h2>Result</h2>
<p><strong>Rule-based:</strong> {{rule['label']}} (score={{rule['score']}})</p>
<pre>{{features}}</pre>
<a href="/">Analyze another</a>
"""

@app.route('/', methods=['GET','POST'])
def index():
    if request.method == 'POST':
        f = request.files.get('emailfile')
        eml_bytes = f.read()
        features = extract_features_from_bytes(eml_bytes)
        rule_res = classify_by_rules(features)
        return render_template_string(RESULT_HTML, rule=rule_res, features=features)
    return INDEX_HTML

if __name__ == '__main__':
    app.run(debug=False)
