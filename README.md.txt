# Blue Team Project 03 – Traffic Classification with ML (CYBER-N201)

Classifies network flows as benign or botnet command-and-control using only flow metadata, so it still works on encrypted traffic.

## Structure
- `phase1_lab/` – our first attempt: own lab capture (Wireshark) and a fake beacon. Kept as documentation.
- `phase2_dataset/` – the final project on CIC-IDS2017 (Friday morning file, benign vs bot).

## Results (test set, 55,214 flows, 584 bots)
Chosen model: Gradient Boosting, threshold 0.995 – precision 1.000, recall 0.622, F1 0.767, PR-AUC 0.814, no false alarms.

## Run order (phase2_dataset)
1. Download `Friday-WorkingHours-Morning.pcap_ISCX.csv` (CIC-IDS2017, MachineLearningCSV) into `phase2_dataset/data/`.
2. Run the notebooks in order: `step1_explore` → `step2_clean` → `step3_features` → `step4_split` → `step5_models` → `step5c_final_models` → `step6_misclassified` → `step7_explainability` → `step10_numbers`.
3. Live scoring: `cd phase2_dataset` then `python -m uvicorn api:app --port 8000`; open http://127.0.0.1:8000/docs.

## Files
- `results/best_model.joblib` – model, feature list and threshold
- `results/step5c_metrics.csv`, `step6_misclassified.csv`, `step7_importance.csv` – evaluation, error breakdown, feature importance
- `api.py` – FastAPI service (`/health`, `/score`)



Karim Mohamed Ahmed Elsayed
Youssef Mohamed Abdelhamid 