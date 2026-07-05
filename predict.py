import joblib

# Load the trained model and vectorizer
try:
    model = joblib.load('cve_model.pkl')
    vectorizer = joblib.load('vectorizer.pkl')
    print("AI Brain Loaded Successfully!")
except:
    print("Error: Could not find the model files. Make sure you are in the right folder.")

def get_prediction():
    print("\n" + "="*40)
    text = input("Paste CVE Description (or type 'exit'): ")
    
    if text.lower() == 'exit':
        return False

    # 1. Convert text to numbers
    text_tfidf = vectorizer.transform([text])
    
    # 2. Make prediction
    prediction = model.predict(text_tfidf)[0]
    
    # 3. Calculate confidence
    probs = model.predict_proba(text_tfidf)
    confidence = max(probs[0]) * 100

    print(f"\nPREDICTED SEVERITY: {prediction.upper()}")
    print(f"CONFIDENCE SCORE: {confidence:.2f}%")
    print("="*40)
    return True

if __name__ == "__main__":
    running = True
    while running:
        running = get_prediction()