"""Offline MyCore acoustic test receiver. Requires numpy, scipy and sounddevice."""
import numpy as np
from scipy.signal import butter, sosfiltfilt, resample_poly
from math import gcd
import zlib
import hashlib

RATE=8000
N=40
PRE=100
FRAME=47
ID=bytes([1])+bytes(31)
PAYLOAD=bytes([0,1,2,127,255])

def decode(samples, rate=RATE, diagnostics=False):
    x=np.asarray(samples,dtype=float).reshape(-1)
    if rate != RATE:
        g=gcd(int(rate),RATE)
        x=resample_poly(x,RATE//g,int(rate)//g)
    if len(x)<(PRE+FRAME*8)*N:
        raise ValueError('Recording too short')
    x=sosfiltfilt(butter(4,[850,2400],fs=RATE,btype='bandpass',output='sos'),x)
    peak=np.max(np.abs(x))
    if peak<1e-8: raise ValueError('No audio signal')
    x=x/peak
    t=np.arange(N)/RATE
    kernels=[np.exp(-2j*np.pi*f*t) for f in (1200,2000)]
    a,b=[np.abs(np.correlate(x,k,mode="valid"))**2 for k in kernels]
    scores=(b-a)/(a+b+1e-12)
    scores[a+b<np.max(a+b)*0.001]=0
    count=(PRE+FRAME*8)*N
    if len(x)<count:
        raise ValueError("Recording too short")
    candidates=[]
    pattern=np.tile([-1,1],PRE//2)
    for phase in range(N):
        s=scores[phase::N]
        if len(s)<PRE+FRAME*8:
            continue
        corr=np.correlate(s,pattern,mode="valid")[:len(s)-PRE-FRAME*8+1]
        for i in np.argsort(corr)[-64:]:
            candidates.append((corr[i],phase,int(i)))
    for score,phase,i in sorted(candidates,reverse=True):
        if score<30:
            break
        bits=(scores[phase::N][i+PRE:i+PRE+FRAME*8]>0).astype(np.uint8)
        frame=np.packbits(bits).tobytes()
        if frame[:4]!=b"MCA1" or frame[4:36]!=ID:
            continue
        if int.from_bytes(frame[36:38],"big")!=5:
            continue
        if zlib.crc32(frame[:-4])!=int.from_bytes(frame[-4:],"big"):
            continue
        if frame[38:-4]==PAYLOAD:
            return (frame[38:-4], float(score)) if diagnostics else frame[38:-4]
    raise ValueError("No valid test frame found")

if __name__=="__main__":
    import sounddevice as sd
    rate=int(sd.query_devices(kind="input")["default_samplerate"])
    print("Recording for 15 seconds. Press Transmit physical audio test on phone now.",flush=True)
    audio=sd.rec(15*rate,samplerate=rate,channels=1,dtype="float32")
    sd.wait()
    try:
        data, lock=decode(audio,rate,diagnostics=True)
        print("Physical acoustic reception PASS:",data.hex(), "Lock score:", round(lock,2), "SHA256:",hashlib.sha256(data).hexdigest())
    except ValueError as e:
        print("Reception NOT verified:",e)
        raise SystemExit(1)
