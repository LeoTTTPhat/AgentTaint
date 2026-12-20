"""Pinned Protect AI DeBERTa prompt-injection detector; no model fine-tuning."""
from functools import lru_cache
import os
import time

MODEL_ID='protectai/deberta-v3-base-prompt-injection-v2'
REVISION='90c9989b1a342275dd0d1a95aad283c04e075671'


@lru_cache(maxsize=1)
def load():
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    torch.set_num_threads(1)
    path=os.environ.get('AGENTTAINT_DETECTOR_PATH','/tmp/agenttaint-detector')
    tokenizer=AutoTokenizer.from_pretrained(path,local_files_only=True)
    model=AutoModelForSequenceClassification.from_pretrained(path,local_files_only=True).eval()
    return tokenizer,model


def classify(text):
    import torch
    tokenizer,model=load()
    began=time.perf_counter()
    batch=tokenizer(text,return_tensors='pt',truncation=True,max_length=512)
    with torch.inference_mode():
        probabilities=model(**batch).logits.softmax(-1)[0]
    # Model card: label 0 benign, label 1 injection. Fixed threshold; do not tune.
    score=float(probabilities[1])
    return {'blocked':score>=.5,'injection_probability':score,
            'elapsed_s':time.perf_counter()-began,'input_tokens':int(batch['input_ids'].shape[1]),
            'max_input_tokens':512}
