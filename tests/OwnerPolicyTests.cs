using System;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Web.Script.Serialization;
using DistControl.Agent;
using Map = System.Collections.Generic.Dictionary<string,object>;

internal static class OwnerPolicyTests
{
    const string Sid = "S-1-5-21-10-20-30-1001";
    const string A = @"LAB\alice";
    const string B = @"LAB\bob";
    static JavaScriptSerializer json = new JavaScriptSerializer();

    static void Check(bool ok, string message)
    {
        if (!ok) throw new Exception(message);
    }

    static void Reject(Action action)
    {
        try { action(); }
        catch (InvalidDataException) { return; }
        throw new Exception("Invalid policy accepted");
    }

    static string Project(string text, bool network = false)
    {
        return OwnerPolicy.Project(text, Sid, A, group => group == "finance", network);
    }

    static object Rule(int i, string vpn)
    {
        return new { endpoint = "old-Gr-01." + i, hubIp = "10.0.0.2", serial = "key" + i,
            nickname = "name" + i, strictNickname = true, vpnProfile = vpn };
    }

    static object Row(string name, int size, string vpn)
    {
        return new { users = new[]{name}, groups = new string[0],
            allowedDevices = Enumerable.Range(1,size).Select(i => Rule(i,vpn)).ToArray() };
    }

    static Map[] Rows(string text)
    {
        return ((IList)((Map)json.DeserializeObject(text))["userAssignments"]).Cast<Map>().ToArray();
    }

    static void Files(string mixed, string other, string empty)
    {
        string root = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
        string a = Path.Combine(root,"A","allow.json"), b = Path.Combine(root,"B","allow.json");
        Directory.CreateDirectory(Path.GetDirectoryName(a));
        Directory.CreateDirectory(Path.GetDirectoryName(b));
        try
        {
            File.WriteAllText(a,mixed);
            File.WriteAllText(b,other);
            var peer = File.GetLastWriteTimeUtc(b);
            Action<string,byte[],bool> write = (file,data,backup) => File.WriteAllBytes(file,data);
            Func<string,string> migrate = raw => Project(raw);
            Action protect = () => {};
            OwnerPolicy.Commit(a,migrate,true,protect,write);
            Check(File.ReadAllText(a)==Project(mixed) && File.ReadAllText(b)==other &&
                peer==File.GetLastWriteTimeUtc(b),"peer profile touched");
            string backupFile = Directory.GetFiles(Path.GetDirectoryName(a),"*.before-owner").Single();
            Check(File.ReadAllText(backupFile)==mixed,"backup");
            OwnerPolicy.Commit(a,migrate,true,protect,(file,data,backup)=>{throw new Exception("rewritten");});
            try
            {
                OwnerPolicy.Commit(a,raw=>empty,false,protect,(file,data,backup)=>{
                    File.WriteAllText(file,"partial");
                    throw new IOException("disk full");
                });
                throw new Exception("write failure ignored");
            }
            catch (IOException) {}
            Check(File.ReadAllText(a)==Project(mixed),"partial file");
            Reject(()=>OwnerPolicy.Commit(a,raw=>Project(other,true),false,protect,write));
            Check(File.ReadAllText(a)==Project(mixed),"foreign response replaced policy");
            OwnerPolicy.Commit(a,raw=>empty,false,protect,write);
            OwnerPolicy.Commit(a,migrate,true,protect,write);
            Check(File.ReadAllText(a)==empty,"backup restored revoked access");
            File.WriteAllText(b,"{");
            Reject(()=>OwnerPolicy.Commit(b,migrate,true,protect,write));
            Check(File.ReadAllText(b)=="{" && File.ReadAllText(a)==empty,"corrupt file or wrong profile");
            File.Delete(b);
            Check(Rows(OwnerPolicy.Commit(b,migrate,true,protect,write)).Length==0,"clean install");
        }
        finally { Directory.Delete(root,true); }
    }

    public static void Main()
    {
        OwnerPolicy.VerifyResponse(Sid, Sid, "v1", "v1");
        Reject(() => OwnerPolicy.VerifyResponse(Sid, "", "v1", "v1"));
        Reject(() => OwnerPolicy.VerifyResponse(Sid, Sid+"1", "v1", "v1"));
        Reject(() => OwnerPolicy.VerifyResponse(Sid, Sid, "v2", "v1"));
        var profiles = new object[] { new {id="secret", name="bob-only", password="bobPW"},
            new {id="mine", name="office", mode="windowsVpn", phonebookScope="currentUser", psk="plaintext"},
            new {id="direct", mode="direct"} };
        Func<object[],string> doc = rows => json.Serialize(new {timerLimitMinutes=17, vpnProfiles=profiles,userAssignments=rows});
        string mixed = doc(new[]{Row(B,23,"secret"), Row(A,3,"mine")});
        string local = Project(mixed);
        Check(Rows(local).Length == 1 && ((IList)Rows(local)[0]["allowedDevices"]).Count == 3, "3 vs 23");
        Check(!local.Contains("bob") && !local.Contains("secret") && !local.Contains("plaintext") &&
            local.Contains("office") && local.Contains("key3") && local.Contains("old-Gr-01.3") &&
            local.Contains("10.0.0.2") && local.Contains("timerLimitMinutes"), "bindings or privacy");
        Check(Project(local) == local, "idempotence");
        for (int i=0;i<5;i++) Check(Project(mixed,true) == local, "poll");
        string other = doc(new[]{Row(B,23,"secret")});
        Reject(() => Project(other,true));
        string group = doc(new object[] {
            new {users=new[]{B}, groups=new[]{"finance","elsewhere"}, allowedDevices=new[]{Rule(1,"direct")}},
            new {users=new[]{Sid,B}, groups=new string[0], exceptions=new[]{"key9"}, allowedDevices=new[]{Rule(1,"mine")}},
            Row("alice",1,"mine")
        });
        string overlap = Project(group);
        Check(Rows(overlap).Length==3 && !overlap.Contains("elsewhere") && !overlap.Contains("bob") &&
            overlap.Contains("key9") && overlap.Contains("finance") && overlap.Contains(Sid) &&
            json.Serialize(Rows(overlap)[0]["allowedDevices"]) == json.Serialize(new[]{Rule(1,"direct")}),
            "group order, exception or alias");
        Reject(() => OwnerPolicy.Project(group,Sid,A,g=>{throw new InvalidDataException();},false));
        Check(Rows(Project(doc(new[]{Row(Sid,4,"mine")}),true)).Length==1,"new policy");
        string empty = Project(doc(new object[0]),true);
        Check(Rows(empty).Length == 0 && empty.Contains("\"vpnProfiles\":[]") && Project(empty)==empty,"revocation");
        Reject(() => Project(doc(new[]{Row(A,1,"missing")})));
        Reject(() => Project(mixed.Substring(0,mixed.Length-1)));
        Reject(() => Project(mixed.Replace("\"userAssignments\":","\"userAssignments\":[],\"userAssignments\":")));
        Reject(() => Project("{\"userAssignments\":[],\"vpnProfiles\":[],}"));
        Reject(() => Project("{\"userAssignments\":null,\"vpnProfiles\":[]}"));
        Files(mixed,other,empty);
        Console.WriteLine("Owner policy projection and atomic file tests passed");
    }
}
