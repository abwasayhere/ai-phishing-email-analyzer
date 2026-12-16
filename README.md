# AI Phishing Email Analyzer

A machine-learning system that detects phishing emails before they reach the user. Built as our final Data Structures & Algorithms group project at Bahria University Lahore.

## How it works

1. **Dataset** — trained on a large labelled corpus of phishing and legitimate emails (dataset not included in this repo due to size).
2. **Cleaning** — `data_cleaning.py` prepares the raw emails; `data_checker.py` validates them.
3. **Training** — `model_train.py` vectorizes the email text and trains the classifier; the trained model and vectorizer are saved in `AI_Models/`.
4. **Prediction** — `predict.py` classifies a new email as phishing or safe.
5. **App** — `app.py` serves the analyzer as a web app: paste an email, get an instant verdict.

## Run it

```bash
pip install -r requirements.txt
python app.py
```

## Team

Group project — Abdul Wasay, Haroon Ch and team, BSCS, Bahria University Lahore.
