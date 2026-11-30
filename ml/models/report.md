# sentinelX model report

Trained 2026-11-30 15:32 on **412 rows** from **28 recorded scenarios**
(class counts: {'port_scan': 150, 'normal': 202, 'syn_flood': 60}).

## Random Forest classifier — grouped 3-fold cross-validation
Whole scenarios are held out per fold, so the model is tested on runs it never saw.

```
              precision    recall  f1-score   support

      normal      1.000     0.995     0.998       202
   port_scan      0.904     1.000     0.949       150
   syn_flood      1.000     0.750     0.857        60

    accuracy                          0.961       412
   macro avg      0.968     0.915     0.935       412
weighted avg      0.965     0.961     0.960       412
```

### Confusion matrix
| actual \ predicted | normal | port_scan | syn_flood |
|---|---|---|---|
| **normal** | 201 | 1 | 0 |
| **port_scan** | 0 | 150 | 0 |
| **syn_flood** | 0 | 15 | 45 |

## Isolation Forest (trained on normal traffic only)
- Threshold: -0.1057 (0.5 percentile of normal windows with >= 30 packets)
- Share of known-attack rows it flags as anomalous **without ever seeing attacks**: **100.0%**
- Caveat: it only knows the kinds of normal traffic it was trained on. In a test that held out a
  whole normal traffic *type*, ~19% of those windows looked anomalous. That is why the
  classifier decides first and the anomaly detector only covers what the classifier calls normal.

## Most important features
- `dports` — 0.213
- `handshake_ratio` — 0.149
- `payload_in` — 0.120
- `mean_len_in` — 0.118
- `pkts_in` — 0.059
- `pkts_out` — 0.056
- `syn_in` — 0.049
- `syn_ratio` — 0.045
