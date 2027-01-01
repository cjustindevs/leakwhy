"""Held-out Git histories. Each step is (message, line in app.py, origin?).

truth = (purpose, action). Actions follow the written policy:
  remove  diagnostic, and a later commit closes the same problem
  mask    diagnostic but not closed, or a record that is required
  review  the history gives no reason, or a feature depends on the data
"""
P = "def run(student, subject):\n    save(student, subject)\n"
def body(*lines): return "def run(student, subject):\n" + "".join("    " + l + "\n" for l in lines) + "    save(student, subject)\n"
ONE = body('print("run", student.email)')
MULTI = body('print(', '    "run",', '    student.email,', ')')
LOG = "import logging\nlogger = logging.getLogger(__name__)\n\n\n" + body('logger.info("run %s", student.email)')
NOFIELD = body('print("run")')
INDENT = body('if subject:', '    print("run", student.email)')
COMMENT = body('# show who is running', 'print("run", student.email)')
OTHER = ONE + "\n\ndef other():\n    return 1\n"

CASES = [
 ("debug_closed", [("Start project", P), ("Add debug print for failed enrollment #14", ONE, 1), ("Fix #14: retry when the queue is full", OTHER)], "diagnostic", "remove"),
 ("debug_closed_reformat", [("Start project", P), ("Trace duplicate enrollment, issue #20", ONE, 1), ("Resolves #20 by adding a unique key", OTHER), ("Apply black", MULTI)], "diagnostic", "remove"),
 ("debug_open", [("Start project", P), ("Temporary output while we investigate slow saves #31", ONE, 1), ("Add other()", OTHER)], "diagnostic", "mask"),
 ("debug_no_issue", [("Start project", P), ("Debugging the save function", ONE, 1)], "diagnostic", "mask"),
 ("debug_filipino", [("Simula ng project", P), ("Pang-debug ng enrollment #8", ONE, 1), ("Naayos na ang #8", OTHER)], "diagnostic", "remove"),
 ("debug_field_added_later", [("Start project", P), ("Print when a run starts", NOFIELD), ("Include email to troubleshoot #41", ONE, 1), ("Closes #41", OTHER)], "diagnostic", "remove"),
 ("debug_then_logger", [("Start project", P), ("Trace missing confirmations #50", ONE, 1), ("Use logging instead of print", LOG), ("Fixed #50, wrong template id", LOG + "\nX = 1\n")], "diagnostic", "remove"),
 ("debug_then_indented", [("Start project", P), ("Debug empty subject, #61", ONE, 1), ("Only when a subject is given", INDENT)], "diagnostic", "mask"),
 ("audit", [("Start project", P), ("Log enrollment for the yearly audit", LOG, 1)], "required", "mask"),
 ("policy_reformat", [("Start project", P), ("Keep a record of each run, required by the registrar policy", ONE, 1), ("Reformat", MULTI)], "required", "mask"),
 ("compliance_comment", [("Start project", P), ("Compliance: record who enrolled", ONE, 1), ("Explain the output", COMMENT)], "required", "mask"),
 ("feature_display", [("Start project", P), ("Show the student email on the confirmation screen", ONE, 1)], "functional", "review"),
 ("feature_receipt", [("Start project", P), ("Print receipt with contact details", ONE, 1), ("Apply black", MULTI)], "functional", "review"),
 ("vague_update", [("first commit", P), ("update", ONE, 1)], "unknown", "review"),
 ("vague_fix", [("first commit", P), ("fix", ONE, 1), ("more changes", OTHER)], "unknown", "review"),
 ("vague_reformat", [("first commit", P), ("wip", ONE, 1), ("Apply black", MULTI)], "unknown", "review"),
 ("bulk_first_commit", [("Initial commit", ONE, 1)], "unknown", "review"),
 ("upload_via_web", [("Add files via upload", ONE, 1), ("Update README.md", OTHER)], "unknown", "review"),
 ("other_words_for_debug", [("Start project", P), ("See what the function receives, #70", ONE, 1), ("Fixes #70", OTHER)], "diagnostic", "remove"),
 ("other_words_for_closed", [("Start project", P), ("Debug blank email #72", ONE, 1), ("Blank emails are gone now (#72)", OTHER)], "diagnostic", "remove"),
 ("misleading_word", [("Start project", P), ("Show enrollment while debugging is off", ONE, 1)], "functional", "review"),
 ("reason_in_body", [("Start project", P), ("Enrollment output\n\nThe auditor asked for a line per student.", ONE, 1)], "required", "mask"),
 ("partial_fix", [("Start project", P), ("Debug lost emails #80", ONE, 1), ("Does not fix #80 yet, only a retry", OTHER)], "diagnostic", "mask"),
 ("field_replaced", [("Start project", P), ("Print the phone to debug #90", body('print("run", student.phone)')), ("Print the email instead, for the audit file", ONE, 1)], "required", "mask"),
 ("file_moved", [("Start project", P), ("Debug slow enrollment #95", ONE, 1), ("MOVE", None), ("Fix #95 with an index", OTHER)], "diagnostic", "remove"),
]
