import io,os,sys,tarfile,zipfile
R=sys.argv[1]; w=lambda p,b:(os.makedirs(os.path.dirname(f"{R}/{p}"),exist_ok=True),open(f"{R}/{p}","wb").write(b))
def z(d,pad=20000):
    d={"mimetype":"application/epub+zip",**d,"pad.jpg":b"\xff\xd8"+os.urandom(pad)}
    if "META-INF/container.xml" not in d and "in.epub" not in d: d["META-INF/container.xml"]="<container/>"
    b=io.BytesIO()
    with zipfile.ZipFile(b,"w",zipfile.ZIP_DEFLATED) as f:
        for k,v in d.items(): f.writestr(k,v,zipfile.ZIP_STORED if k=="mimetype" else None)
    return b.getvalue()
PNG=b"\x89PNG\r\n\x1a\n"+b"x"*300; book={"mimetype":"application/epub+zip","OEBPS/a.xhtml":"<p>powershell and cmd.exe are only words here</p>","OEBPS/c.png":PNG,"js/kobo.js":"var a=1;","oceanofpdf.com":"x"*300}
w("torrents/ok/good book's (1) name.epub",z(book)); w("torrents/ok/cover.jpg",b"\xff\xd8\xff"+b"y"*300); w("torrents/ok/note.txt",b"REM not a script"); w("torrents/ok/paper.pdf",b"%PDF-1.4 text"); w("torrents/ok/zero.epub",b"\0"*500)
w("torrents/ok/RARBG.exe",b"This is not an .exe file. Placeholder.")
w("torrents/bad/The Book.pdf.lnk",b"L\0\0\0\x01\x14\x02\0"+b"test"*50); w("torrents/bad/Book.torrent",b"MZ"+b"test"*200)
t=io.BytesIO(); f=tarfile.open(fileobj=t,mode="w"); i=tarfile.TarInfo("Books/x.ps1"); i.size=4; f.addfile(i,io.BytesIO(b"test")); f.close(); w("torrents/bad/Read Me.pdf",t.getvalue())
w("torrents/bad/info.png",b"REM test\r\n"+b"test\r\n"*300)
w("torrents/bad/scripts.epub",z({"P/C.VBS":"' test","P/pe.png":PNG}))
w("torrents/bad/back wards.epub",z({"a.xhtml":"<p/>","P/x.jpg":"'llehsrewop' tset"}))
w("torrents/bad/zipped.zip",z({"in.epub":z({"a.xhtml":"<p/>","b.cmd":"rem test"})}))
w("torrents/bad/trick\nBOOK 1 x.lnk",b"L\0\0\0\x01\x14\x02\0"+b"t"*99); w("torrents/doubt/empty.epub",z({"mimetype":"x"})); w("torrents/doubt/x.rar",b"Rar!test")
w("ingest/new.epub",z({"a.xhtml":"<p/>","setup.exe":b"MZ"+b"t"*300})); w("unfinished/t/E.lnk",b"L\0\0\0\x01\x14\x02\0"+b"t"*99)
w("torrents/ok/ad.epub",z({"a.xhtml":"<p>Look up <b>LokePub</b></p>"})); K={"a.xhtml":"<p/>"}
w("detect/size-small.epub",z(K,100)); w("detect/size-big.epub",z(K,400000)); w("detect/header.epub",z({**K,"font.ttf":b"MZ"+b"t"*300})); w("detect/extension.epub",z({**K,"run.hta":"test"}))
w("detect/string.epub",z({**K,"note.css":"EICAR-STANDARD-"+"ANTIVIRUS-TEST-FILE"})); w("detect/page.epub",z({"a.xhtml":"<a href='vbscript:test'>x</a>"})); w("detect/remote.epub",z({"a.xhtml":"<script src='https://example.com/x.js'></script>"}))
w("detect/fingerprint.epub",z({**K,"data.bin":"known bad test file"})); w("detect/nocontainer.epub",z({"in.epub":"x",**K})); w("detect/clean.epub",z(K)); w("detect/harmless words.epub",z({"a.xhtml":"<p>How to use PowerShell and cmd.exe, eval() and CreateObject</p>"}))
AD='''<!-- noveldb-epub-ad -->\n<div style="x"><p><strong>Fake dating is fun.</strong></p>\n<p>Look up <a href="https://www.lokepub.com/">Lokepub</a>.</p></div>\n'''
page=lambda b:'<html xmlns="http://www.w3.org/1999/xhtml"><head><title>t</title></head><body>'+b+"</body></html>"
w("ads/two pages.epub",z({"mimetype":"application/epub+zip","a.xhtml":page("<p>Story one.</p>"+AD+"<p>Story two.</p>"),"b.xhtml":page("<p>Three.</p>"+AD+"<p>Four.</p>"),"c.xhtml":page("<p>Untouched  &nbsp; page</p>")}))
w("ads/left in.epub",z({"a.xhtml":page("<p>"+"Real story text that must never be lost. "*20+"Look up Lokepub.</p>")}))
w("ads/stamp.epub",z({"a.xhtml":page("<p>One.</p><div><p><a href=\"https://oceanofpdf.com\"><i>OceanofPDF.com</i></a></p></div><p>He read it on OceanofPDF.com.</p>")}))
for n in ("ignore me/bad.epub","trusted/tiny.epub","by hash.epub","deep/samples/x.epub","skip size/tiny.epub","skip size/bad.epub","notes.vbs"): w("exc/"+n,z({**K,**({"r.vbs":"test"} if "bad" in n or "samples" in n else {}),**({"h":"by hash"} if "hash" in n else {})},100))
w("evil/Fake Book.epub",z({"mimetype":"application/epub+zip","META-INF/container.xml":'<container version="1.0" xmlns="urn:oasis:names:tc:opendocument:xmlns:container"><rootfiles><rootfile full-path="c.opf" media-type="application/oebps-package+xml"/></rootfiles></container>',"c.opf":"<package/>","a.xhtml":"<p/>","r.vbs":"' test"}))

E=lambda u:f'<encryption><EncryptedData><CipherData><CipherReference URI="{u}"/></CipherData></EncryptedData></encryption>'
w("detect/video.epub",z({**K,"v/5.mkv":b"7z\xbc\xaf\x27\x1c"+b"t"*300})); w("detect/autoit.epub",z({**K,"x.au3":"; test"})); w("detect/cipher.epub",z({**K,"META-INF/encryption.xml":E("OEBPS/&#46;&#46;/%2e%2e/x")}))
w("detect/fonts.epub",z({**K,"META-INF/encryption.xml":E("OEBPS/fonts/../a.otf")}))
w("detect/entity.epub",z({"a.xhtml":'<!DOCTYPE html [<!ENTITY x SYSTEM "file:///test">]><p>&x;</p>'})); w("detect/entity16.epub",z({**K,"c.opf":'<!DOCTYPE p [<!ENTITY x SYSTEM "file:///test">]><p/>'.encode("utf-16")}))
w("detect/refresh.epub",z({"a.xhtml":'<meta http-equiv="refresh" content="0;url=https://example.com"/>'})); w("detect/form.epub",z({"a.xhtml":"<form action='x'></form>"})); w("detect/picture.epub",z({"a.xhtml":'<img alt="" src="https://example.com/p.png"/>'})); w("detect/share.epub",z({"a.xhtml":r'<img src="\\example\p.png"/>'}))
b=io.BytesIO(); f=zipfile.ZipFile(b,"w"); [f.writestr(k,v) for k,v in {"a.xhtml":"<p/>","mimetype":"application/epub+zip","META-INF/container.xml":"<container/>","pad.jpg":b"\xff\xd8"+os.urandom(20000)}.items()]; f.close(); w("detect/order.epub",b.getvalue())
G='<b class="c">Generated by ABC Amber LIT Conv<a href="http://www.processtext.com/abclit.html" class="d">erter, http://www.processtext.com/abclit.html</a></b>'
w("detect/amber.epub",z({"a.xhtml":page("<p>One.</p><p> "+G+"</p><p>He reached above "+G+" the watchman.</p><p>end"+G+"start</p><p id=\"k\">"+G+"</p><p>ABC Amber LIT Converter<br/>http://www.processtext.com/abclit.html</p><p>He liked amber &amp; the ABC.</p>"),"t.xhtml":page("<p>x</p>").replace("<title>t","<title>A Book_mobilism"),"u.xhtml":page("<p>y</p>").replace("<title>t","<title>ABC Amber LIT Converter")}))

L=lambda *h:z({"a.xhtml":page("".join(f'<p><a class="x" href="{u}">x</a></p>' for u in h))})
w("detect/link-script.epub",L("java&#10;script:alert(1)")); w("detect/link-data.epub",L("data:text/plain,test")); w("detect/link-program.epub",L("https://example.com/get/Book%2Eexe?x=1")); w("detect/link-number.epub",L("http://192.0.2.7/a.html")); w("detect/link16.epub",z({"a.xhtml":page('<a href="http://192.0.2.7/">x</a>').encode("utf-16")}))
w("detect/link-note.epub",L("https://bit.ly/x","http://www.jane@example.com")); w("detect/link-ok.epub",L("https://example.com/a.html","https://example.com","mailto:a@example.com","javascript:void(0)","b.xhtml#n1","http://127.0.0.1/x","//example.com/exe","https://example.com/1.2.3.4","http://[broken"))
