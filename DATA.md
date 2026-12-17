# Recorded inputs and comparison

`checks.json` holds only the number of eligible rendered person-instances and the number not covered, for each of two configurations on the same split. Coverage was defined by the original instance-mask pixel rule (at least 90% of the visible instance mask covered). These are person-instances across rendered frames, not unique people, frames, or environments. The two denominators are the same cohort, not additive.

The replay subtracts misses from each denominator, divides by that denominator, and checks both the exact recorded fraction and its two-place percentage: 112/12,081 (0.93%) and 497/12,081 (4.11%). It also checks which is higher. The fractions and denominators come from the pre-existing claims ledger; the printed percentages and direction were recorded separately in the study's decision log. These are comparisons of existing records about the same run, not independent experiments.

Only the rendered test split and its pixel rule are in scope. No other datasets, real-person data, images, clips, annotations, models, per-instance rows, gate outcomes, or pilot responses are included.
