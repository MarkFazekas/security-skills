# Keep known findings away from finders, but recheck them

Deleting earlier results before a new assessment keeps the search independent, but in practice it also lost open weaknesses that the next round did not find again. We store known findings in a file that finders never see, and recheck every open one after the search.
