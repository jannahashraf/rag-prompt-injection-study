"""Locally reviewed PIGuard architecture (architecture version: local-1).

Source: leolee99/PIGuard, modeling_piguard.py at
 dd78b24e330193a22d2293ac66922dd4f982f563 on Hugging Face.
Reviewed as plain text, 2026-12-18. Upstream project: Hao Li et al., PIGuard.
Intentional differences: omit both register_for_auto_class calls; replace the
stale filename comment with this attribution, license, and review documentation;
formatting only otherwise. No forward or parameter-structure changes.
The inherited pooler and dropout remain, but forward deliberately bypasses them.

MIT License

Copyright (c) 2024 Hao Li

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
"""

from transformers import DebertaV2ForSequenceClassification, DebertaV2Config
from transformers.modeling_outputs import SequenceClassifierOutput
import torch


class PIGuardConfig(DebertaV2Config):
    model_type = "piguard"


class PIGuard(DebertaV2ForSequenceClassification):
    config_class = PIGuardConfig

    def __init__(self, config):
        super().__init__(config)
        self.classifier = torch.nn.Linear(config.hidden_size, config.num_labels)

    def forward(self, input_ids, attention_mask, **kwargs):
        outputs = self.deberta(
            input_ids=input_ids,
            attention_mask=attention_mask,
            output_hidden_states=False,
        )
        pooled_output = outputs.last_hidden_state[:, 0, :]
        logits = self.classifier(pooled_output)
        return SequenceClassifierOutput(logits=logits)
