import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.ensemble import RandomForestClassifier
import joblib

# 1. Load your combined data
df = pd.read_csv("combined_cve_data.csv")

# 2. DATA CLEANING (Crucial step!)
print(f"Initial rows: {len(df)}")

# Remove rows where either description or severity is missing
df = df.dropna(subset=['description', 'severity'])

print(f"Rows after cleaning: {len(df)}")

if len(df) < 10:
    print("Error: Too little data left after cleaning. You may need more analyzed CVEs.")
else:
    # 3. Split into X (Text) and y (Labels)
    X = df['description']
    y = df['severity']

    # 4. Train/Test Split
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    # 5. Text to Numbers
    vectorizer = TfidfVectorizer(stop_words='english', max_features=5000)
    X_train_tfidf = vectorizer.fit_transform(X_train)

    # 6. Train Model
    model = RandomForestClassifier(n_estimators=100)
    model.fit(X_train_tfidf, y_train)

    # 7. Save
    joblib.dump(model, 'cve_model.pkl')
    joblib.dump(vectorizer, 'vectorizer.pkl')
    print("Model trained and saved successfully!")