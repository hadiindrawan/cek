"""Trim cells, normalise headers and sort rows of a CSV file."""
import csv
import sys


def tidy(path):
    with open(path, newline="") as f:
        rows = [[cell.strip() for cell in row] for row in csv.reader(f)]
    if not rows:
        return
    header = [h.lower().replace(" ", "_") for h in rows[0]]
    body = sorted(rows[1:])
    with open(path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(header)
        writer.writerows(body)


if __name__ == "__main__":
    tidy(sys.argv[1])
