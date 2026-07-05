import json
import pandas as pd
import glob
import os

def load_all_cve_files(folder_path):
    """
    Scans the subfolder for all .json files, extracts CVE ID, 
    Description, and CVSS Severity, and returns a master DataFrame.
    """
    all_rows = []
    
    # This finds all .json files inside your 'cve_json' folder
    file_pattern = os.path.join(folder_path, "*.json")
    json_files = glob.glob(file_pattern)
    
    if not json_files:
        print(f"Error: No JSON files found in: {os.path.abspath(folder_path)}")
        return pd.DataFrame()
        
    print(f"Found {len(json_files)} files. Starting extraction...")

    for file_path in json_files:
        file_name = os.path.basename(file_path)
        print(f"Reading: {file_name}...")
        
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
                
                # Navigate NVD 2.0 structure
                vulnerabilities = data.get('vulnerabilities', [])
                
                for item in vulnerabilities:
                    cve_node = item.get('cve', {})
                    
                    # 1. Extract English Description
                    descriptions = cve_node.get('descriptions', [])
                    desc_text = next((d['value'] for d in descriptions if d['lang'] == 'en'), None)
                    
                    # 2. Extract CVSS Severity (Check 3.1, then 3.0)
                    metrics = cve_node.get('metrics', {})
                    cvss_list = metrics.get('cvssMetricV31') or metrics.get('cvssMetricV30', [])
                    
                    if cvss_list and desc_text:
                        cvss_data = cvss_list[0].get('cvssData', {})
                        all_rows.append({
                            'cve_id': cve_node.get('id'),
                            'description': desc_text,
                            'severity': cvss_data.get('baseSeverity')
                        })
                        
        except Exception as e:
            print(f"Skipping {file_name} due to error: {e}")
            
    return pd.DataFrame(all_rows)

# --- EXECUTION ---
if __name__ == "__main__":
    # Point to the subfolder where your 3 JSON files are kept
    target_folder = "cve_json"

    # Process files and create the master table
    df = load_all_cve_files(target_folder)

    if not df.empty:
        print("\n" + "="*40)
        print("SUCCESS: DATA EXTRACTION COMPLETE")
        print("="*40)
        print(f"Total CVEs collected: {len(df)}")
        print("\nSeverity Breakdown:")
        print(df['severity'].value_counts())
        
        # Save the master file in the same folder as main.py
        output_name = "combined_cve_data.csv"
        df.to_csv(output_name, index=False)
        print(f"\nMaster file saved as: {output_name}")
    else:
        print("\nExtraction failed. Ensure your JSON files are in the 'cve_json' folder.")