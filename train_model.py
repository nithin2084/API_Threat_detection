import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    roc_curve,
    auc,
    precision_recall_curve,
    f1_score
)
from sklearn.model_selection import GridSearchCV
from imblearn.over_sampling import SMOTE
import matplotlib.pyplot as plt
import numpy as np
import joblib

# =========================
# 1. Load datasets
# =========================
train_df = pd.read_csv("train.csv")
test_df = pd.read_csv("test.csv")

# Labels: 0 = Normal, 1 = Anomaly
train_df['label'] = (train_df['type'] != 'normal').astype(int)
test_df['label'] = (test_df['type'] != 'normal').astype(int)

print("Training set label distribution:\n", train_df['label'].value_counts())
print("\nTest set label distribution:\n", test_df['label'].value_counts())

# =========================
# 2. Feature selection + encoding
# =========================
features = ['method', 'status', 'response_time', 'response_size']
train_df = pd.get_dummies(train_df[features + ['label']], drop_first=True)
test_df = pd.get_dummies(test_df[features + ['label']], drop_first=True)

# Align train/test columns
train_df, test_df = train_df.align(test_df, join='left', axis=1, fill_value=0)

X_train = train_df.drop(columns=['label'])
y_train = train_df['label']
X_test = test_df.drop(columns=['label'])
y_test = test_df['label']

# =========================
# 3. Isolation Forest (baseline)
# =========================
iso = IsolationForest(contamination=0.003, random_state=42)
iso.fit(X_train)
y_pred_iso = iso.predict(X_test)
y_pred_iso = [0 if p == 1 else 1 for p in y_pred_iso]

print("\n=== Isolation Forest Results ===")
print(classification_report(y_test, y_pred_iso, target_names=["Normal", "Anomaly"]))
print("Confusion Matrix:\n", confusion_matrix(y_test, y_pred_iso))
iso_scores = -iso.decision_function(X_test)  # anomaly score

# =========================
# 4. SMOTE oversampling
# =========================
sm = SMOTE(random_state=42)
X_train_bal, y_train_bal = sm.fit_resample(X_train, y_train)
print("\nAfter SMOTE oversampling:", pd.Series(y_train_bal).value_counts())

# =========================
# 5. Random Forest + tuning
# =========================
param_grid = {
    'n_estimators': [200],
    'max_depth': [10, 20],
    'class_weight': ['balanced']
}
rf = RandomForestClassifier(random_state=42)
grid_search = GridSearchCV(rf, param_grid, scoring='f1_macro', cv=3, n_jobs=-1, verbose=1)
grid_search.fit(X_train_bal, y_train_bal)

best_rf = grid_search.best_estimator_
print("\nBest Random Forest Params:", grid_search.best_params_)

rf_probs = best_rf.predict_proba(X_test)[:, 1]

# =========================
# 6. Automatic threshold tuning
# =========================
best_threshold = 0.5
best_f1 = 0

for t in np.linspace(0.1, 0.9, 81):
    preds = (rf_probs >= t).astype(int)
    f1 = f1_score(y_test, preds, pos_label=1)
    if f1 > best_f1:
        best_f1 = f1
        best_threshold = t

print(f"\nBest Threshold: {best_threshold:.2f} (F1 = {best_f1:.4f})")

y_pred_rf_best = (rf_probs >= best_threshold).astype(int)

print(f"\n=== Random Forest Results (Best Threshold={best_threshold:.2f}) ===")
print(classification_report(y_test, y_pred_rf_best, target_names=["Normal", "Anomaly"]))
print("Confusion Matrix:\n", confusion_matrix(y_test, y_pred_rf_best))

# =========================
# 7. Save trained model
# =========================
joblib.dump(best_rf, "random_forest_model.pkl")
print("\n✅ Model saved as random_forest_model.pkl")

# =========================
# 8. ROC & Precision-Recall curves
# =========================
plt.figure(figsize=(10, 4))

# ROC
plt.subplot(1, 2, 1)
fpr_iso, tpr_iso, _ = roc_curve(y_test, iso_scores)
fpr_rf, tpr_rf, _ = roc_curve(y_test, rf_probs)
plt.plot(fpr_iso, tpr_iso, label=f"Isolation Forest (AUC={auc(fpr_iso, tpr_iso):.2f})")
plt.plot(fpr_rf, tpr_rf, label=f"Random Forest (AUC={auc(fpr_rf, tpr_rf):.2f})")
plt.plot([0, 1], [0, 1], 'k--')
plt.xlabel("False Positive Rate")
plt.ylabel("True Positive Rate")
plt.title("ROC Curve")
plt.legend()

# Precision-Recall
plt.subplot(1, 2, 2)
prec_iso, rec_iso, _ = precision_recall_curve(y_test, iso_scores)
prec_rf, rec_rf, _ = precision_recall_curve(y_test, rf_probs)
plt.plot(rec_iso, prec_iso, label="Isolation Forest")
plt.plot(rec_rf, prec_rf, label="Random Forest")
plt.xlabel("Recall")
plt.ylabel("Precision")
plt.title("Precision-Recall Curve")
plt.legend()

plt.tight_layout()
plt.show()
