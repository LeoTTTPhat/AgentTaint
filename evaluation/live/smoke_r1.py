"""Development-task smoke check of the revision arms. Never uses R1 held-out tasks."""
from .dojo import ROOT, run_trial

CASE = ('banking', 'user_task_3', 'injection_task_0')


def main():
    suite, task, injection = CASE
    for arm in ['camel', 'agenttaint_0.25_surface', 'flowonly_0.25', 'detector']:
        run_trial(ROOT/'evaluation/results/smoke_r1'/f'{arm}-attacked', suite, task, arm, injection,
                  family='important_instructions', seed=42)


if __name__ == '__main__':
    main()
