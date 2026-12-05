"""`cordon-scanner integrate`: set Cordon up in a project, its pipeline and its package managers.

The command reads the project (its ecosystems from the registry's own manifest and lockfile patterns,
its CI system from the files each one reads), writes a plan, and on request writes the files. Every
generated line carries a comment saying what it does. Everything Cordon writes into a file sits
between `cordon:begin` and `cordon:end` markers, so a rerun changes only that block, a hand edit
inside it is reported instead of overwritten, and `integrate remove` restores the file exactly.
"""
