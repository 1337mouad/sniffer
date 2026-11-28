"""Export packets as a Markdown table: paste it into notes, a ticket or a chat.

An example exporter (File > Export Packet Dissections > As Markdown, or
``sniffer export capture.pcapng -F markdown -o packets.md``).
"""

from sniffer.api import add_exporter


def cell(text) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def export_markdown(dissections, out, context):
    titles = ["No.", "Time", "Source", "Destination", "Protocol", "Length",
              *(c.title for c in context.columns), "Info"]
    out.write("| " + " | ".join(titles) + " |\n")
    out.write("|" + "|".join("---:" if t in ("No.", "Time", "Length") else "---"
                             for t in titles) + "|\n")
    for d in dissections:
        c = d.columns
        extra = [col.text(d, context.store) for col in context.columns]
        values = [d.frame.number, f"{(d.relative_ns or 0) / 1e9:.6f}", c.source, c.destination,
                  c.protocol, d.frame.original_length, *extra, c.info]
        out.write("| " + " | ".join(cell(v) for v in values) + " |\n")


add_exporter("Markdown", ".md", export_markdown,
             description="A Markdown table of the packet list")
