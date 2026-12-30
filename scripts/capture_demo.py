"""Capture real typed PTY commands, exact process output; render terminal + captions.
No simulated output, animation interpolation, copyrighted music or network.
"""
import os, sys, pty, fcntl, termios, struct, time, select, subprocess, tempfile, json, re, shlex, math, textwrap, pathlib, wave
from PIL import Image, ImageDraw, ImageFont
import numpy as np

ROOT=pathlib.Path(__file__).resolve().parents[1]
work=pathlib.Path(tempfile.mkdtemp(prefix="accessreview-capture-"))
output=ROOT/"docs"/"demo.mp4"
demo_db=work/"review.sqlite"; demo_out=work/"export.json"
def ff(*a): return subprocess.run(["ffmpeg","-hide_banner","-loglevel","error","-y",*map(str,a)],check=True)
scenes=[
("01 | Reconcile the HR snapshot","python scripts/demo.py ingest","AccessReview compares fictional employee status, role rules and actual account exports. This run finds ten access exceptions and recognizes one valid temporary approval."),
("02 | Inspect reviewer queue","python scripts/demo.py queue","The queue prioritizes an enabled former employee account, residual access after a transfer, expired exceptions and records needing investigation."),
("03 | Record a human approval","python scripts/demo.py approve","A reviewer explicitly approves the request to disable the fictional former employee account. The tool records a decision, but never changes the account."),
("04 | Reject a stale review","python scripts/demo.py stale","An outdated revision is refused instead of overwriting a newer decision. This protects concurrent reviewers from losing previous work."),
("05 | Export only approved requests","python scripts/demo.py export","The export contains the approved request and its audit event, ready for authorized human verification. No connector is called."),
("06 | Verify the actual artifact","python scripts/demo.py inspect","The actual JSON contains a request-only record, reviewer identifier and revision history. These are not executed account changes.")
]
audio_parts=[]
durations=[]
for idx,(_,_,caption) in enumerate(scenes):
    txt=work/f"voice-{idx}.txt"; txt.write_text(caption)
    wav=work/f"voice-{idx}.wav"
    ff("-f","lavfi","-i",f"flite=textfile={txt}:voice=slt","-ar","48000","-ac","1","-af","volume=0.85",wav)
    with wave.open(str(wav),"rb") as w:
        audio_parts.append(np.frombuffer(w.readframes(w.getnframes()),dtype=np.int16).copy())
        durations.append(w.getnframes()/w.getframerate())
print("Narration lengths:",durations,flush=True)
master,slave=pty.openpty()
fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack("HHHH",22,110,0,0))
env=os.environ.copy(); env.update(TERM="dumb",PS1="review$ ",PROMPT_COMMAND="",DEMO_DB=str(demo_db),DEMO_OUT=str(demo_out),PYTHONUNBUFFERED="1")
proc=subprocess.Popen(["bash","--noprofile","--norc","-i"],cwd=ROOT,env=env,stdin=slave,stdout=slave,stderr=slave,start_new_session=True)
os.close(slave)
events=[]; t0=time.monotonic()
def poll(seconds):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        good,_,_=select.select([master],[],[],max(0,min(.03,deadline-time.monotonic())))
        if good:
            try: data=os.read(master,65536)
            except OSError: return
            if data: events.append((time.monotonic()-t0,data.decode("utf-8","replace")))
def send(line):
    for c in line:
        os.write(master,c.encode())
        poll(.016)
    os.write(master,b"\n")
blocks=[]
poll(.4)
for i,(title,cmd,caption) in enumerate(scenes):
    start=time.monotonic()-t0
    send(cmd)
    poll(max(5.5,durations[i]+1.3)-(time.monotonic()-t0-start))
    end=time.monotonic()-t0
    blocks.append((start,end,title,caption))
    print(f"Captured {title} {end-start:.2f}s",flush=True)
poll(.2)
end=time.monotonic()-t0
os.write(master,b"exit\n")
proc.wait(timeout=5); os.close(master)
transcript="".join(x for _,x in events)
if "Approved requests: 1" not in transcript or "request_only True" not in transcript or "Finding changed" not in transcript or not demo_out.exists():
    raise RuntimeError("Captured process failed; inspect genuine output.")
(work/"pty_events.json").write_text(json.dumps(events))
(ROOT/"docs"/"demo-transcript.txt").write_text(transcript.replace("\r\n","\n"))
fps=24;nframes=math.ceil(end*fps);duration=nframes/fps
samples=np.zeros(round(duration*48000),dtype=np.int16)
for i,(start,stop,_,_) in enumerate(blocks):
    begin=round((start+.35)*48000); voice=audio_parts[i]
    samples[begin:begin+len(voice)]=voice
voicefile=work/"narration.wav"
with wave.open(str(voicefile),"wb") as w:
    w.setnchannels(1);w.setsampwidth(2);w.setframerate(48000);w.writeframes(samples.tobytes())
W,H=1280,720
regular="/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
semibold="/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
mono="/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
font=ImageFont.truetype(mono,17);small=ImageFont.truetype(regular,17);bold=ImageFont.truetype(semibold,26);cap=ImageFont.truetype(regular,22)
# Actual terminal events only. Reconstruct carriage/newline and wrapping. No fake results.
def screen(history,cols=110,rows=21):
    completed=[]; cur=""
    for c in history:
        if c=="\n": completed.append(cur);cur=""
        elif c=="\r": pass
        elif c=="\b": cur=cur[:-1]
        elif ord(c)>=32 and c!="\x7f":
            cur+=c
            if len(cur)==cols: completed.append(cur);cur=""
    return (completed+[cur])[-rows:]
enc=subprocess.Popen(["ffmpeg","-hide_banner","-loglevel","error","-y","-f","rawvideo","-pixel_format","rgb24","-video_size",f"{W}x{H}","-framerate",str(fps),"-i","-","-i",str(voicefile),"-c:v","libx264","-preset","veryfast","-crf","19","-pix_fmt","yuv420p","-c:a","aac","-b:a","128k","-movflags","+faststart","-shortest",str(output)],stdin=subprocess.PIPE)
history=""; event_index=0; current=0
for frame in range(nframes):
    t=frame/fps
    while event_index<len(events) and events[event_index][0]<=t:
        history+=events[event_index][1];event_index+=1
    while current+1<len(blocks) and t>=blocks[current][1]:
        current+=1
    start,stop,title,caption=blocks[current]
    im=Image.new("RGB",(W,H),"#101b29");d=ImageDraw.Draw(im)
    d.text((44,23),"ACCESSREVIEW",fill="#f0f6ff",font=bold)
    d.text((300,29),"HR ACCESS REVIEW  /  ACTUAL CLI CAPTURE",fill="#8fc7c5",font=small)
    d.rounded_rectangle((43,74,1237,570),radius=14,fill="#0b1220",outline="#31465b",width=2)
    d.text((65,90),title,fill="#77e5c4",font=bold)
    d.line((65,127,1214,127),fill="#304153",width=1)
    lines=screen(history)
    for j,line in enumerate(lines):
        clr="#8eedd5" if line.startswith("review$") else "#e5eaf1"
        d.text((65,139+19*j),line,fill=clr,font=font)
    d.rectangle((44,587,1236,590),fill="#394c60")
    d.rectangle((44,587,44+int(1192*t/max(.01,duration)),590),fill="#4ed7af")
    # Two-line burned captions, original spoken narration.
    for j,line in enumerate(textwrap.wrap(caption,width=95)[:3]):
        d.text((46,604+j*26),line,fill="#f0f5fa",font=cap)
    enc.stdin.write(im.tobytes())
enc.stdin.close()
if enc.wait(): raise RuntimeError("Encoding failed")
print("Captured native process, video duration",duration, "frames",nframes,flush=True)
print("Video:",output,flush=True)
