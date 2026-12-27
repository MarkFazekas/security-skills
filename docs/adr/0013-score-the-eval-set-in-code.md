# Score the eval set in code, and leave doubt to a person

Whether a reviewer found a planted weakness could be judged by a model, but that would cost money at every scoring, vary, and tend to agree with a reviewer of its own kind. So code compares the file, the line or symbol, and a family of CWEs with the answers. When these do not all fit, it does not guess: a person decides, and the decision is kept. A run that failed or was refused is no miss, because that would mix up what a reviewer cannot find with what it could not do.

Reviewers run in Claude Code's restricted mode on copies outside this repo, with a copy of the plugin that lacks the answers. A container would separate them better, but would need a login inside it and one more tool on the machine. As a check, a run whose transcript names this repo does not count. The safe twin shares all files with its sample except one, so that the pair differs in the control and in nothing that gives it away.
