"""Quick smoke test: send the same image as both original and suspicious."""
import numpy as np
import cv2
import requests
import io
import json

# Generate a small test image (100x100 blue square)
img = np.zeros((100, 100, 3), dtype=np.uint8)
img[:, :] = (255, 128, 0)  # BGR orange
cv2.circle(img, (50, 50), 30, (0, 255, 0), -1)

_, buf = cv2.imencode('.png', img)
img_bytes = buf.tobytes()

# Send the SAME image as both original and suspicious
files = {
    'original': ('test.png', io.BytesIO(img_bytes), 'image/png'),
    'suspicious': ('test.png', io.BytesIO(img_bytes), 'image/png'),
}

print("Sending IDENTICAL images...")
r = requests.post('http://localhost:8000/api/v1/compare/image', files=files)
result = r.json()
print(json.dumps(result, indent=2))

assert result['classification'] == 'AUTHENTIC', f"Expected AUTHENTIC, got {result['classification']}"
assert result['similarity_score'] == 100.0, f"Expected 100.0, got {result['similarity_score']}"
assert result['manipulation_probability'] == 0.0, f"Expected 0.0, got {result['manipulation_probability']}"
print("\n[PASS] Identical images correctly classified as AUTHENTIC")

# Now send a MODIFIED version
img2 = img.copy()
img2[20:80, 20:80] = (0, 0, 255)  # Red square overlay = obvious manipulation

_, buf2 = cv2.imencode('.png', img2)
img2_bytes = buf2.tobytes()

files2 = {
    'original': ('test.png', io.BytesIO(img_bytes), 'image/png'),
    'suspicious': ('modified.png', io.BytesIO(img2_bytes), 'image/png'),
}

print("\nSending MODIFIED images...")
r2 = requests.post('http://localhost:8000/api/v1/compare/image', files=files2)
result2 = r2.json()
print(json.dumps(result2, indent=2))

assert result2['manipulation_probability'] > 10, f"Expected >10% manipulation, got {result2['manipulation_probability']}"
print(f"\n[PASS] Modified images classified as {result2['classification']} with {result2['manipulation_probability']}% manipulation")
