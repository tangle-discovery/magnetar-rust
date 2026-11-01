# Keep the repair; leave the security claim at zero

Keep the Shout repair. Shout is the part that checks which instruction the program executes at each step. The repair stops it accepting several instructions where exactly one is required.

The tests support this local correction. They accept a valid proof—a file showing that a program ran correctly—and reject the altered examples. They leave the security of the complete system unproved, so its declared security level should stay at zero.

Change this recommendation if an independent test finds an invalid proof that passes, or a complete security proof establishes the required protection for the entire system. Measurements, code, and remaining assumptions are in the [technical audit](audit.md).
