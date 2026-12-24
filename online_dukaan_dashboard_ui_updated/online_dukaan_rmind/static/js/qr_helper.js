// Zero-dependency Mobile Camera Barcode / QR Scanner using Browser BarcodeDetector API
async function startCameraScanner(videoEl, onDetected, onError) {
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    onError("Camera access is only available on HTTPS or localhost.");
    return null;
  }
  try {
    const stream = await navigator.mediaDevices.getUserMedia({
      video: { facingMode: "environment" }
    });
    videoEl.srcObject = stream;
    await videoEl.play();

    if ("BarcodeDetector" in window) {
      const detector = new BarcodeDetector({
        formats: ["ean_13", "ean_8", "code_128", "upc_a", "qr_code"]
      });
      let active = true;
      const loop = async () => {
        if (!active) return;
        try {
          const codes = await detector.detect(videoEl);
          if (codes.length > 0) {
            active = false;
            stream.getTracks().forEach(t => t.stop());
            onDetected(codes[0].rawValue);
            return;
          }
        } catch (e) {}
        requestAnimationFrame(loop);
      };
      requestAnimationFrame(loop);
      return () => {
        active = false;
        stream.getTracks().forEach(t => t.stop());
      };
    } else {
      onError("Is browser me native BarcodeDetector nahi hai — kripya barcode number type karein ya USB scanner use karein.");
      stream.getTracks().forEach(t => t.stop());
      return null;
    }
  } catch (err) {
    onError("Camera permission denied ya camera nahi mila.");
    return null;
  }
}
