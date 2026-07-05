import streamlit as st
import joblib

# Page configuration
st.set_page_config(page_title="AI CVE Predictor", page_icon="🛡️")

st.title("🛡️ CVE Severity Predictor")
st.markdown("Predicting vulnerability impact using **Random Forest NLP**.")

# Load the model
@st.cache_resource # This keeps the model in memory so it stays fast
def load_ai():
    model = joblib.load('cve_model.pkl')
    vectorizer = joblib.load('vectorizer.pkl')
    return model, vectorizer

try:
    model, vectorizer = load_ai()
    
    # UI Input
    desc = st.text_area("Paste CVE Description here:", placeholder="e.g., Buffer overflow in the HTTP server...")

    if st.button("Analyze Severity"):
        if desc:
            # Prediction Logic
            tfidf_desc = vectorizer.transform([desc])
            prediction = model.predict(tfidf_desc)[0]
            probs = model.predict_proba(tfidf_desc)
            confidence = max(probs[0]) * 100
            
            # Color coding for severity
            colors = {"CRITICAL": "red", "HIGH": "orange", "MEDIUM": "blue", "LOW": "green"}
            color = colors.get(prediction.upper(), "grey")
            
            st.markdown(f"### Predicted Severity: :{color}[{prediction.upper()}]")
            st.progress(confidence / 100)
            st.write(f"**Confidence Score:** {confidence:.2f}%")
        else:
            st.warning("Please enter a description first.")

except Exception as e:
    st.error(f"Error loading model: {e}. Did you run train_model.py first?")

st.sidebar.info("This AI was trained on 76,000+ NVD records (2024-2026).")