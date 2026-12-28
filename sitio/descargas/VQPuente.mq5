//+------------------------------------------------------------------+
//| Puente VQ · conecta MetaTrader 5 con VeriQuaes Mercados           |
//| - Abre un servidor SOLO en 127.0.0.1 (tu propia PC).             |
//| - Manda tus precios del bróker al gráfico de veriquaes.com.      |
//| - Para operar desde VeriQuaes, MetaTrader te pregunta primero.   |
//|   El permiso vale solo para esa cuenta y ese navegador.          |
//| Nada pasa por servidores de VeriQuaes. Probalo primero en DEMO.  |
//| Al ponerlo en un gráfico: pestaña Dependencias > tildar          |
//| "Permitir importación DLL" (usa ws2_32.dll, la red de Windows).  |
//+------------------------------------------------------------------+
#property copyright "VeriQuaes - codigo abierto"
#property link      "https://veriquaes.com/mercados/"
#property version   "1.40"
#property description "Puente VQ: precios de tu broker en VeriQuaes Mercados y ordenes con confirmacion. Solo escucha en 127.0.0.1."
#include <Trade\Trade.mqh>

input int    Puerto          = 8789;                    // Puerto local (si esta ocupado, prueba los 4 siguientes)
input bool   PermitirOrdenes = true;                    // VeriQuaes puede PEDIRTE permiso para operar
input string ClaveSecreta    = "";                      // Clave manual (opcional, no hace falta)
input double MaxLotes        = 0.10;                    // Tope de lotes por orden
input string OrigenPermitido = "https://veriquaes.com"; // Sitio que puede conectarse

#import "ws2_32.dll"
int   WSAStartup(ushort ver,uchar &data[]);
int   WSACleanup();
ulong socket(int af,int type,int proto);
int   bind(ulong s,uchar &addr[],int len);
int   listen(ulong s,int backlog);
ulong accept(ulong s,uchar &addr[],int &len);
int   recv(ulong s,uchar &buf[],int len,int flags);
int   send(ulong s,uchar &buf[],int len,int flags);
int   closesocket(ulong s);
int   ioctlsocket(ulong s,int cmd,uint &arg);
int   WSAGetLastError();
#import

#define SOCK_INVALID 0xFFFFFFFFFFFFFFFF
ulong  g_srv=SOCK_INVALID;
bool   g_wsa=false;
CTrade g_trade;
int    g_port=0;
uint   g_no=0;           // cuándo se respondió "No" por última vez
#define VQ_MAGIC 87890012   // marca las operaciones abiertas desde VeriQuaes, para no mezclarlas con las de otros robots

//--- utilidades JSON
string J(string s){StringReplace(s,"\\","\\\\");StringReplace(s,"\"","\\\"");StringReplace(s,"\r"," ");StringReplace(s,"\n"," ");return "\""+s+"\"";}
string D(double v,int dg){return DoubleToString(v,dg);}
string Hdr(string req,string name)
  {
   string low=req;StringToLower(low);string k="\r\n"+name+":";StringToLower(k);
   int p=StringFind(low,k);if(p<0)return "";
   int e=StringFind(req,"\r\n",p+2);if(e<0)e=StringLen(req);
   string v=StringSubstr(req,p+StringLen(k),e-p-StringLen(k));StringTrimLeft(v);StringTrimRight(v);return v;
  }
int Hx(ushort c){return c>='0'&&c<='9'?c-'0':c>='A'&&c<='F'?c-'A'+10:c>='a'&&c<='f'?c-'a'+10:-1;}
string Dec(string v)   // %23 -> #  (simbolos como "EURUSD#")
  {
   string o="";int n=StringLen(v);
   for(int i=0;i<n;i++)
     {
      ushort c=StringGetCharacter(v,i);
      if(c=='%'&&i+2<n){int a=Hx(StringGetCharacter(v,i+1)),b=Hx(StringGetCharacter(v,i+2));if(a>=0&&b>=0){o+=ShortToString((ushort)(a*16+b));i+=2;continue;}}
      o+=ShortToString(c);
     }
   return o;
  }
string Q(string query,string key)
  {
   string parts[];int n=StringSplit(query,'&',parts);
   for(int i=0;i<n;i++){int eq=StringFind(parts[i],"=");if(eq>0&&StringSubstr(parts[i],0,eq)==key)return Dec(StringSubstr(parts[i],eq+1));}
   return "";
  }
string JV(string body,string key)   // valor simple de un JSON plano {"k":"v","n":1.2}
  {
   int p=StringFind(body,"\""+key+"\"");if(p<0)return "";
   p=StringFind(body,":",p);if(p<0)return "";p++;
   while(p<StringLen(body)&&(StringGetCharacter(body,p)==' '))p++;
   if(StringGetCharacter(body,p)=='"'){int e=StringFind(body,"\"",p+1);return e<0?"":StringSubstr(body,p+1,e-p-1);}
   int e=p;while(e<StringLen(body)){ushort ch=StringGetCharacter(body,e);if(ch==','||ch=='}'||ch==' ')break;e++;}
   return StringSubstr(body,p,e-p);
  }
ENUM_TIMEFRAMES TF(string s)
  {
   if(s=="M1")return PERIOD_M1; if(s=="M5")return PERIOD_M5; if(s=="M15")return PERIOD_M15; if(s=="M30")return PERIOD_M30;
   if(s=="H1")return PERIOD_H1; if(s=="H4")return PERIOD_H4; if(s=="D1")return PERIOD_D1; if(s=="W1")return PERIOD_W1; if(s=="MN1")return PERIOD_MN1;
   return PERIOD_H1;
  }
long TzOff(){long o=(long)(TimeTradeServer()-TimeGMT());return (long)MathRound(o/900.0)*900;}  // diferencia horaria del servidor del broker

//--- permiso para operar: se guarda en la carpeta MQL5 > Files, uno por cuenta. Se borra con "Quitar permiso" en VeriQuaes
string KeyFile(){return "VQPuente_"+IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN))+".key";}
string LoadKey()
  {
   if(!FileIsExist(KeyFile()))return "";
   int f=FileOpen(KeyFile(),FILE_READ|FILE_TXT|FILE_ANSI);if(f==INVALID_HANDLE)return "";
   string k=FileReadString(f);FileClose(f);StringTrimLeft(k);StringTrimRight(k);
   string sv=AccountInfoString(ACCOUNT_SERVER);int n=StringLen(sv);          // clave + servidor: otra cuenta con el mismo número no vale
   return (StringLen(k)==64+n&&StringSubstr(k,64)==sv)?StringSubstr(k,0,64):"";
  }
bool SaveKey(string k)
  {
   int f=FileOpen(KeyFile(),FILE_WRITE|FILE_TXT|FILE_ANSI);if(f==INVALID_HANDLE)return false;
   FileWriteString(f,k+AccountInfoString(ACCOUNT_SERVER));FileClose(f);return LoadKey()==k;
  }
string NewKey()
  {
   MathSrand((int)(GetMicrosecondCount()&0x7FFFFFFF));
   string s=IntegerToString((long)GetMicrosecondCount())+"|"+IntegerToString((long)TimeLocal())+"|"+IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN))+"|"+DoubleToString(AccountInfoDouble(ACCOUNT_EQUITY),8)+"|"+TerminalInfoString(TERMINAL_DATA_PATH);
   for(int i=0;i<16;i++)s+="|"+IntegerToString(MathRand())+IntegerToString((long)GetMicrosecondCount());
   uchar a[],k[],r[];StringToCharArray(s,a,0,WHOLE_ARRAY,CP_UTF8);ArrayResize(k,0);
   if(CryptEncode(CRYPT_HASH_SHA256,a,k,r)!=32)return "";
   string h="";for(int i=0;i<32;i++)h+=StringFormat("%02x",(int)r[i]);return h;
  }
bool KeyOk(string t)
  {
   if(t==""||!PermitirOrdenes)return false;
   if(ClaveSecreta!=""&&t==ClaveSecreta)return true;
   string k=LoadKey();return k!=""&&t==k;
  }

//--- caja de órdenes: cuánto se gana o se pierde, según el cálculo del propio bróker
string Money(bool buy,string s,double lots,double open,double close)   // en la moneda de la cuenta; "null" si no se puede calcular
  {
   double v=0;
   if(open<=0||close<=0||lots<=0||!OrderCalcProfit(buy?ORDER_TYPE_BUY:ORDER_TYPE_SELL,s,lots,open,close,v))return "null";
   return D(v,2);
  }
bool Hedge(){return AccountInfoInteger(ACCOUNT_MARGIN_MODE)==ACCOUNT_MARGIN_MODE_RETAIL_HEDGING;}   // si no, el broker junta todo en una sola posición
// objetivos "lotes:precio,lotes:precio" (hasta 4)
int Partes(string t,double &pl[],double &pt[])
  {
   ArrayResize(pl,0);ArrayResize(pt,0);if(t=="")return 0;
   string a[];int n=StringSplit(t,',',a);if(n<1||n>4)return -1;
   ArrayResize(pl,n);ArrayResize(pt,n);
   for(int i=0;i<n;i++)
     {
      int c=StringFind(a[i],":");if(c<=0)return -1;
      pl[i]=StringToDouble(StringSubstr(a[i],0,c));pt[i]=StringToDouble(StringSubstr(a[i],c+1));
      if(pl[i]<=0||pt[i]<0)return -1;
     }
   return n;
  }
string TipoOrden(long t)
  {
   if(t==ORDER_TYPE_BUY_LIMIT||t==ORDER_TYPE_SELL_LIMIT)return "limit";
   if(t==ORDER_TYPE_BUY_STOP||t==ORDER_TYPE_SELL_STOP)return "stop";
   return "stop limit";
  }
// orden Limit: queda esperando en el broker hasta que el precio llegue o la canceles
bool Limite(string s,bool buy,double lots,double px,double sl,double tp,ulong &tk,uint &rc,string &msg)
  {
   ENUM_ORDER_TYPE_FILLING f[3]={ORDER_FILLING_RETURN,ORDER_FILLING_FOK,ORDER_FILLING_IOC};
   for(int i=0;i<3;i++)
     {
      MqlTradeRequest q;MqlTradeResult z;ZeroMemory(q);ZeroMemory(z);
      q.action=TRADE_ACTION_PENDING;q.magic=VQ_MAGIC;q.symbol=s;q.volume=lots;q.price=px;q.sl=sl;q.tp=tp;
      q.type=buy?ORDER_TYPE_BUY_LIMIT:ORDER_TYPE_SELL_LIMIT;q.type_filling=f[i];q.type_time=ORDER_TIME_GTC;q.comment="VeriQuaes";
      bool ok=OrderSend(q,z);tk=z.order;rc=z.retcode;msg=z.comment;
      if(ok&&(rc==TRADE_RETCODE_PLACED||rc==TRADE_RETCODE_DONE))return true;
      if(rc!=TRADE_RETCODE_INVALID_FILL)return false;   // solo se reintenta si el broker no acepta esa forma de ejecución
     }
   return false;
  }

//--- inicio
int OnInit()
  {
   uchar wsa[512];
   if(WSAStartup(0x0202,wsa)!=0){Print("Puente VQ: no pude iniciar la red de Windows.");return INIT_FAILED;}
   g_wsa=true;
   g_srv=socket(2,1,6);
   if(g_srv==SOCK_INVALID){Print("Puente VQ: no pude abrir el puerto (",WSAGetLastError(),").");return INIT_FAILED;}
   uchar a[16];ArrayInitialize(a,0);
   a[0]=2;a[4]=127;a[7]=1;   // 127.0.0.1
   g_port=0;
   for(int i=0;i<5&&g_port==0;i++){int p=Puerto+i;a[2]=(uchar)((p>>8)&0xFF);a[3]=(uchar)(p&0xFF);if(bind(g_srv,a,16)==0)g_port=p;}
   if(g_port==0){Alert("Puente VQ: los puertos ",Puerto," a ",Puerto+4," están ocupados. ¿Ya tenés otro Puente VQ en otro gráfico?");closesocket(g_srv);g_srv=SOCK_INVALID;return INIT_FAILED;}
   listen(g_srv,8);
   uint nb=1;ioctlsocket(g_srv,(int)0x8004667E,nb);   // sin bloqueo
   g_trade.SetDeviationInPoints(30);
   g_trade.SetExpertMagicNumber(VQ_MAGIC);
   EventSetMillisecondTimer(40);
   Estado();
   Print("Puente VQ listo. Abrí ",OrigenPermitido,"/mercados/ > pestaña MetaTrader > Conectar.");
   return INIT_SUCCEEDED;
  }
void Estado()
  {
   bool perm=PermitirOrdenes&&(ClaveSecreta!=""||LoadKey()!="");
   Comment("Puente VQ listo. Volvé a VeriQuaes: se conecta solo.\nPuerto ",g_port,"  ·  ",(perm?"operar desde VeriQuaes: PERMITIDO (tope "+D(MaxLotes,2)+" lotes por orden)":"solo precios, sin permiso para operar"));
  }
void OnDeinit(const int reason)
  {
   EventKillTimer();
   if(g_srv!=SOCK_INVALID)closesocket(g_srv);
   if(g_wsa)WSACleanup();
   Comment("");
  }
void OnTimer()
  {
   for(int k=0;k<8;k++)
     {
      uchar a[16];int al=16;
      ulong c=accept(g_srv,a,al);
      if(c==SOCK_INVALID)break;
      Handle(c);
     }
  }

//--- respuesta HTTP
void Reply(ulong c,int code,string body,string origin)
  {
   string st=code==200?"OK":code==204?"No Content":code==403?"Forbidden":code==404?"Not Found":"Bad Request";
   uchar b[];int bl=StringToCharArray(body,b,0,WHOLE_ARRAY,CP_UTF8)-1;if(bl<0)bl=0;
   string h="HTTP/1.1 "+IntegerToString(code)+" "+st+"\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\n";
   if(origin!="")h+="Access-Control-Allow-Origin: "+origin+"\r\nVary: Origin\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\nAccess-Control-Allow-Headers: content-type, x-vq-token\r\nAccess-Control-Allow-Private-Network: true\r\nAccess-Control-Max-Age: 600\r\n";
   h+="Content-Length: "+IntegerToString(bl)+"\r\nConnection: close\r\n\r\n";
   uchar hb[];int hl=StringToCharArray(h,hb,0,WHOLE_ARRAY,CP_UTF8)-1;
   send(c,hb,hl,0);
   if(bl>0)
     {
      int off=0;uint t0=GetTickCount();
      while(off<bl&&GetTickCount()-t0<3000)
        {
         uchar part[];int n=MathMin(bl-off,16384);ArrayCopy(part,b,0,off,n);
         int s=send(c,part,n,0);
         if(s>0)off+=s;else{if(WSAGetLastError()!=10035)break;Sleep(2);}
        }
     }
  }
bool OkOrigin(string o)
  {
   if(o=="")return true;
   if(o==OrigenPermitido||o=="https://www.veriquaes.com")return true;
   return false;
  }

// El pedido tiene que venir dirigido a esta PC (127.0.0.1 o localhost) y al puerto del Puente. Asi otro sitio no puede
// hacer pasar su propia direccion por la de tu computadora para leer tu cuenta.
bool OkHost(string h)
  {
   StringToLower(h);string p=":"+IntegerToString(g_port);
   return h=="127.0.0.1"+p||h=="localhost"+p;
  }

string Mal(string m,int &code){code=400;return "{\"ok\":false,\"msg\":"+J(m)+"}";}
// manda la orden, o varias si hay más de un take profit. Primero revisa TODO y recién después manda la primera
string Orden(string s,string side,double lots,double sl,double tp,bool limit,double entry,string partes,int &code)
  {
   if(side!="buy"&&side!="sell")return Mal("falta elegir comprar o vender",code);
   bool buy=side=="buy";int dg=(int)SymbolInfoInteger(s,SYMBOL_DIGITS);
   double step=SymbolInfoDouble(s,SYMBOL_VOLUME_STEP),vmin=SymbolInfoDouble(s,SYMBOL_VOLUME_MIN),lvl=(double)SymbolInfoInteger(s,SYMBOL_TRADE_STOPS_LEVEL)*SymbolInfoDouble(s,SYMBOL_POINT);
   double pl[],pt[];int n=Partes(partes,pl,pt);if(n<0)return Mal("objetivos mal escritos",code);
   if(n==0){n=1;ArrayResize(pl,1);ArrayResize(pt,1);pl[0]=lots;pt[0]=tp;}
   if(n>1&&!Hedge())return Mal("tu cuenta junta todo en una sola posicion: solo admite un take profit",code);
   MqlTick t;if(!SymbolInfoTick(s,t))return Mal("sin precio",code);
   if(limit)
     {
      entry=NormalizeDouble(entry,dg);
      if(entry<=0)return Mal("falta el precio de entrada",code);
      if(buy?entry>=t.ask-lvl:entry<=t.bid+lvl)return Mal(buy?"en una compra Limit, la entrada va por debajo del precio actual":"en una venta Limit, la entrada va por encima del precio actual",code);
     }
   double ref=limit?entry:(buy?t.bid:t.ask),tot=0;   // desde donde el broker mide el stop y el take profit
   sl=sl>0?NormalizeDouble(sl,dg):0;
   if(sl>0&&(buy?sl>=ref-lvl:sl<=ref+lvl))return Mal("el stop loss esta del lado equivocado o demasiado cerca del precio",code);
   for(int i=0;i<n;i++)
     {
      if(step>0)pl[i]=MathFloor(pl[i]/step+1e-9)*step;
      pl[i]=NormalizeDouble(pl[i],8);pt[i]=pt[i]>0?NormalizeDouble(pt[i],dg):0;tot+=pl[i];
      if(pl[i]<vmin-1e-9)return Mal("lotes fuera de rango (minimo "+D(vmin,2)+(n>1?" en cada take profit":"")+", tope "+D(MaxLotes,2)+")",code);
      if(pt[i]>0&&(buy?pt[i]<=ref+lvl:pt[i]>=ref-lvl))return Mal("un take profit esta del lado equivocado o demasiado cerca del precio",code);
     }
   if(tot>MaxLotes+1e-9)return Mal("lotes fuera de rango (minimo "+D(vmin,2)+", tope "+D(MaxLotes,2)+" en total)",code);
   double mg=0;
   if(n>1&&OrderCalcMargin(buy?ORDER_TYPE_BUY:ORDER_TYPE_SELL,s,tot,limit?entry:(buy?t.ask:t.bid),mg)&&mg>AccountInfoDouble(ACCOUNT_MARGIN_FREE))return Mal("no alcanza el margen libre para todas las partes",code);
   int hechas=0;string tks="",msg="";ulong first=0;double px=0;uint rc=0;
   for(int i=0;i<n;i++)
     {
      ulong tk=0;bool ok=false;
      if(limit){ok=Limite(s,buy,pl[i],entry,sl,pt[i],tk,rc,msg);if(ok&&hechas==0)px=entry;}
      else
        {
         g_trade.SetTypeFillingBySymbol(s);   // FOK o IOC, según lo que acepte el broker
         ok=buy?g_trade.Buy(pl[i],s,0,sl,pt[i],"VeriQuaes"):g_trade.Sell(pl[i],s,0,sl,pt[i],"VeriQuaes");
         rc=g_trade.ResultRetcode();msg=g_trade.ResultRetcodeDescription();ok=ok&&(rc==TRADE_RETCODE_DONE||rc==TRADE_RETCODE_PLACED);
         tk=g_trade.ResultOrder();if(ok&&hechas==0)px=g_trade.ResultPrice();
        }
      Print("Puente VQ: ",(limit?"limit ":"orden "),side," ",D(pl[i],2)," ",s,(limit?" a "+D(entry,dg):"")," SL ",D(sl,dg)," TP ",D(pt[i],dg)," -> ",msg);
      if(!ok)break;   // si una parte falla, no se mandan las que siguen
      if(hechas==0)first=tk;
      tks+=(hechas>0?",":"")+IntegerToString((long)tk);hechas++;
     }
   return "{\"ok\":"+(hechas>0?"true":"false")+",\"sent\":"+IntegerToString(hechas)+",\"total\":"+IntegerToString(n)+",\"ticket\":"+IntegerToString((long)first)+",\"tickets\":["+tks+"],\"price\":"+D(px,dg)+
          ",\"retcode\":"+IntegerToString(rc)+",\"msg\":"+J(msg)+"}";
  }

void Handle(ulong c)
  {
   string req="";uchar buf[8192];uint t0=GetTickCount();int need=-1;
   while(GetTickCount()-t0<1500)
     {
      int n=recv(c,buf,8192,0);
      if(n>0)
        {
         req+=CharArrayToString(buf,0,n,CP_UTF8);
         if(StringLen(req)>131072){closesocket(c);return;}   // ningun pedido de VeriQuaes es tan grande
         int he=StringFind(req,"\r\n\r\n");
         if(he>=0)
           {
            if(need<0){string cl=Hdr(req,"Content-Length");long len=StringToInteger(cl);if(len<0||len>65536){closesocket(c);return;}need=he+4+(int)len;}
            if(StringLen(req)>=need)break;
           }
        }
      else if(n==0)break;
      else{if(WSAGetLastError()!=10035)break;Sleep(2);}
     }
   int sp1=StringFind(req," "),sp2=StringFind(req," ",sp1+1);
   if(sp1<0||sp2<0){closesocket(c);return;}
   string method=StringSubstr(req,0,sp1),target=StringSubstr(req,sp1+1,sp2-sp1-1);
   string path=target,query="";int qm=StringFind(target,"?");if(qm>=0){path=StringSubstr(target,0,qm);query=StringSubstr(target,qm+1);}
   string origin=Hdr(req,"Origin");
   if(!OkHost(Hdr(req,"Host"))){Reply(c,403,"{\"ok\":false,\"msg\":\"direccion no permitida\"}","");closesocket(c);return;}
   if(!OkOrigin(origin)){Reply(c,403,"{\"ok\":false,\"msg\":\"origen no permitido\"}","");closesocket(c);return;}
   if(method=="OPTIONS"){Reply(c,204,"",origin);closesocket(c);return;}
   int he=StringFind(req,"\r\n\r\n");string body=he>=0?StringSubstr(req,he+4):"";
   string out="";int code=200;
   if(path=="/ping")
     {
      bool demo=AccountInfoInteger(ACCOUNT_TRADE_MODE)==ACCOUNT_TRADE_MODE_DEMO;
      out="{\"ok\":true,\"name\":\"Puente VQ\",\"ver\":\"1.4\",\"calc\":true,\"broker\":"+J(AccountInfoString(ACCOUNT_COMPANY))+",\"server\":"+J(AccountInfoString(ACCOUNT_SERVER))+
          ",\"account\":"+IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN))+",\"currency\":"+J(AccountInfoString(ACCOUNT_CURRENCY))+",\"balance\":"+D(AccountInfoDouble(ACCOUNT_BALANCE),2)+
          ",\"equity\":"+D(AccountInfoDouble(ACCOUNT_EQUITY),2)+",\"demo\":"+(demo?"true":"false")+",\"orders\":"+(PermitirOrdenes?"true":"false")+",\"pair\":true,\"auth\":"+(KeyOk(Hdr(req,"X-VQ-Token"))?"true":"false")+",\"algo\":"+(TerminalInfoInteger(TERMINAL_TRADE_ALLOWED)&&MQLInfoInteger(MQL_TRADE_ALLOWED)?"true":"false")+",\"maxLots\":"+D(MaxLotes,2)+"}";
     }
   else if(path=="/symbols")
     {
      out="[";int n=SymbolsTotal(true);
      for(int i=0;i<n;i++){string s=SymbolName(i,true);out+=(i>0?",":"")+"["+J(s)+","+IntegerToString(SymbolInfoInteger(s,SYMBOL_DIGITS))+","+J(SymbolInfoString(s,SYMBOL_DESCRIPTION))+"]";}
      out+="]";
     }
   else if(path=="/bars")
     {
      string s=Q(query,"symbol");ENUM_TIMEFRAMES tf=TF(Q(query,"tf"));int cnt=(int)StringToInteger(Q(query,"count"));if(cnt<=0)cnt=1000;if(cnt>5000)cnt=5000;
      long to=StringToInteger(Q(query,"to"));long off=TzOff();
      if(!SymbolSelect(s,true)){Reply(c,404,"{\"ok\":false,\"msg\":\"simbolo desconocido\"}",origin);closesocket(c);return;}
      MqlRates r[];int got=to>0?CopyRates(s,tf,(datetime)(to/1000+off-1),cnt,r):CopyRates(s,tf,0,cnt,r);
      int dg=(int)SymbolInfoInteger(s,SYMBOL_DIGITS);
      out="[";
      for(int i=0;i<got;i++){long t=((long)r[i].time-off)*1000;out+=(i?",":"")+"["+IntegerToString(t)+","+D(r[i].open,dg)+","+D(r[i].high,dg)+","+D(r[i].low,dg)+","+D(r[i].close,dg)+","+IntegerToString(r[i].tick_volume)+"]";}
      out+="]";
     }
   else if(path=="/history")
     {
      // operaciones cerradas (para el diario de VeriQuaes). from = milisegundos UTC
      long fromMs=StringToInteger(Q(query,"from"));datetime from=(datetime)(fromMs>0?fromMs/1000+TzOff():(long)TimeCurrent()-30*86400);
      if(!HistorySelect(from,TimeCurrent()+86400)){out="[]";}
      else
        {
         int n=HistoryDealsTotal();ulong inPos[];double inPx[];long inT[];int m=0;
         ArrayResize(inPos,n);ArrayResize(inPx,n);ArrayResize(inT,n);
         for(int i=0;i<n;i++){ulong d=HistoryDealGetTicket(i);if(d==0)continue;long en=HistoryDealGetInteger(d,DEAL_ENTRY);
            if(en==DEAL_ENTRY_IN){inPos[m]=(ulong)HistoryDealGetInteger(d,DEAL_POSITION_ID);inPx[m]=HistoryDealGetDouble(d,DEAL_PRICE);inT[m]=(long)HistoryDealGetInteger(d,DEAL_TIME);m++;}}
         out="[";int k=0;
         for(int i=n-1;i>=0&&k<500;i--)
           {
            ulong d=HistoryDealGetTicket(i);if(d==0)continue;long en=HistoryDealGetInteger(d,DEAL_ENTRY);
            if(en!=DEAL_ENTRY_OUT&&en!=DEAL_ENTRY_INOUT&&en!=DEAL_ENTRY_OUT_BY)continue;
            string s=HistoryDealGetString(d,DEAL_SYMBOL);int dg=(int)SymbolInfoInteger(s,SYMBOL_DIGITS);ulong pid=(ulong)HistoryDealGetInteger(d,DEAL_POSITION_ID);
            double op=0;long ot=0;for(int j=0;j<m;j++)if(inPos[j]==pid){op=inPx[j];ot=inT[j];break;}
            long ty=HistoryDealGetInteger(d,DEAL_TYPE);string side=(ty==DEAL_TYPE_SELL)?"buy":"sell";
            double pr=HistoryDealGetDouble(d,DEAL_PROFIT)+HistoryDealGetDouble(d,DEAL_SWAP)+HistoryDealGetDouble(d,DEAL_COMMISSION);
            out+=(k++>0?",":"")+"{\"deal\":"+IntegerToString((long)d)+",\"pos\":"+IntegerToString((long)pid)+",\"symbol\":"+J(s)+",\"side\":"+J(side)+
                 ",\"lots\":"+D(HistoryDealGetDouble(d,DEAL_VOLUME),2)+",\"open\":"+D(op,dg)+",\"close\":"+D(HistoryDealGetDouble(d,DEAL_PRICE),dg)+
                 ",\"profit\":"+D(pr,2)+",\"topen\":"+IntegerToString(ot>0?(ot-TzOff())*1000:0)+",\"tclose\":"+IntegerToString(((long)HistoryDealGetInteger(d,DEAL_TIME)-TzOff())*1000)+"}";
           }
         out+="]";
        }
     }
   else if(path=="/tick")
     {
      string s=Q(query,"symbol");MqlTick t;
      if(!SymbolSelect(s,true)||!SymbolInfoTick(s,t)){Reply(c,404,"{\"ok\":false}",origin);closesocket(c);return;}
      int dg=(int)SymbolInfoInteger(s,SYMBOL_DIGITS);
      out="{\"ok\":true,\"bid\":"+D(t.bid,dg)+",\"ask\":"+D(t.ask,dg)+",\"time\":"+IntegerToString(((long)t.time-TzOff())*1000)+"}";
     }
   else if(path=="/positions")
     {
      out="[";int n=PositionsTotal(),k=0;
      for(int i=0;i<n;i++)
        {
         ulong tk=PositionGetTicket(i);if(tk==0)continue;string s=PositionGetString(POSITION_SYMBOL);int dg=(int)SymbolInfoInteger(s,SYMBOL_DIGITS);
         out+=(k++>0?",":"")+"{\"ticket\":"+IntegerToString((long)tk)+",\"symbol\":"+J(s)+",\"side\":"+J(PositionGetInteger(POSITION_TYPE)==POSITION_TYPE_BUY?"buy":"sell")+
              ",\"lots\":"+D(PositionGetDouble(POSITION_VOLUME),2)+",\"price\":"+D(PositionGetDouble(POSITION_PRICE_OPEN),dg)+",\"sl\":"+D(PositionGetDouble(POSITION_SL),dg)+
              ",\"tp\":"+D(PositionGetDouble(POSITION_TP),dg)+",\"profit\":"+D(PositionGetDouble(POSITION_PROFIT),2)+
              ",\"slm\":"+Money(PositionGetInteger(POSITION_TYPE)==POSITION_TYPE_BUY,s,PositionGetDouble(POSITION_VOLUME),PositionGetDouble(POSITION_PRICE_OPEN),PositionGetDouble(POSITION_SL))+
              ",\"tpm\":"+Money(PositionGetInteger(POSITION_TYPE)==POSITION_TYPE_BUY,s,PositionGetDouble(POSITION_VOLUME),PositionGetDouble(POSITION_PRICE_OPEN),PositionGetDouble(POSITION_TP))+",\"own\":"+(PositionGetInteger(POSITION_MAGIC)==VQ_MAGIC||StringFind(PositionGetString(POSITION_COMMENT),"VeriQuaes")==0?"true":"false")+"}";
        }
      out+="]";
     }
   else if(path=="/orders")
     {
      // órdenes que todavía esperan su precio
      out="[";int n=OrdersTotal(),k=0;
      for(int i=0;i<n;i++)
        {
         ulong tk=OrderGetTicket(i);if(tk==0)continue;string s=OrderGetString(ORDER_SYMBOL);int dg=(int)SymbolInfoInteger(s,SYMBOL_DIGITS);long ty=OrderGetInteger(ORDER_TYPE);
         if(ty==ORDER_TYPE_BUY||ty==ORDER_TYPE_SELL||ty==ORDER_TYPE_CLOSE_BY)continue;
         bool buy=ty==ORDER_TYPE_BUY_LIMIT||ty==ORDER_TYPE_BUY_STOP||ty==ORDER_TYPE_BUY_STOP_LIMIT;double v=OrderGetDouble(ORDER_VOLUME_CURRENT),px=OrderGetDouble(ORDER_PRICE_OPEN),sl=OrderGetDouble(ORDER_SL),tp=OrderGetDouble(ORDER_TP);
         out+=(k++>0?",":"")+"{\"ticket\":"+IntegerToString((long)tk)+",\"symbol\":"+J(s)+",\"side\":"+J(buy?"buy":"sell")+",\"type\":"+J(TipoOrden(ty))+",\"lots\":"+D(v,2)+",\"price\":"+D(px,dg)+
              ",\"sl\":"+D(sl,dg)+",\"tp\":"+D(tp,dg)+",\"slm\":"+Money(buy,s,v,px,sl)+",\"tpm\":"+Money(buy,s,v,px,tp)+",\"own\":"+(OrderGetInteger(ORDER_MAGIC)==VQ_MAGIC?"true":"false")+"}";
        }
      out+="]";
     }
   else if(path=="/calc")
     {
      // ganancia y pérdida ANTES de mandar la orden. No manda nada
      string s=Q(query,"symbol");bool buy=Q(query,"side")!="sell";double entry=StringToDouble(Q(query,"entry")),lots=StringToDouble(Q(query,"lots")),sl=StringToDouble(Q(query,"sl"));
      double pl[],pt[];int n=Partes(Q(query,"parts"),pl,pt);MqlTick t;
      if(!SymbolSelect(s,true)||!SymbolInfoTick(s,t)){code=404;out="{\"ok\":false,\"msg\":\"simbolo desconocido\"}";}
      else
        {
         int dg=(int)SymbolInfoInteger(s,SYMBOL_DIGITS);double px=entry>0?entry:(buy?t.ask:t.bid),mg=0;string g="[";
         for(int i=0;i<n;i++)g+=(i>0?",":"")+Money(buy,s,pl[i],px,pt[i]);
         g+="]";
         bool mok=lots>0&&OrderCalcMargin(buy?ORDER_TYPE_BUY:ORDER_TYPE_SELL,s,lots,px,mg);
         out="{\"ok\":true,\"bid\":"+D(t.bid,dg)+",\"ask\":"+D(t.ask,dg)+",\"price\":"+D(px,dg)+",\"sl\":"+Money(buy,s,lots,px,sl)+",\"tps\":"+g+",\"margin\":"+(mok?D(mg,2):"null")+
             ",\"free\":"+D(AccountInfoDouble(ACCOUNT_MARGIN_FREE),2)+",\"equity\":"+D(AccountInfoDouble(ACCOUNT_EQUITY),2)+",\"cur\":"+J(AccountInfoString(ACCOUNT_CURRENCY))+
             ",\"vmin\":"+D(SymbolInfoDouble(s,SYMBOL_VOLUME_MIN),4)+",\"step\":"+D(SymbolInfoDouble(s,SYMBOL_VOLUME_STEP),4)+
             ",\"lvl\":"+D((double)SymbolInfoInteger(s,SYMBOL_TRADE_STOPS_LEVEL)*SymbolInfoDouble(s,SYMBOL_POINT),dg)+",\"hedge\":"+(Hedge()?"true":"false")+"}";
        }
     }
   else if(path=="/pair")
     {
      // pedir permiso para operar: decide la persona, acá en MetaTrader. Solo lo puede pedir el sitio (con origen conocido)
      if(method!="POST"||origin==""){code=400;out="{\"ok\":false,\"msg\":\"pedido no valido\"}";}
      else if(!PermitirOrdenes){code=403;out="{\"ok\":false,\"msg\":\"PermitirOrdenes esta apagado en el Puente\"}";}
      else if(g_no>0&&GetTickCount()-g_no<5000){code=403;out="{\"ok\":false,\"no\":true,\"msg\":\"permiso rechazado\"}";}
      else
        {
         bool demo=AccountInfoInteger(ACCOUNT_TRADE_MODE)==ACCOUNT_TRADE_MODE_DEMO;
         string q="¿Permitís que VeriQuaes mande órdenes a esta cuenta?\nAllow VeriQuaes to send orders to this account?\n\n"+
                  (demo?"Cuenta DEMO":"¡ATENCIÓN! CUENTA REAL, con dinero de verdad / REAL ACCOUNT")+"  "+IntegerToString(AccountInfoInteger(ACCOUNT_LOGIN))+"  ·  "+AccountInfoString(ACCOUNT_COMPANY)+
                  "\nTope / max: "+D(MaxLotes,2)+" lotes por orden\n"+origin+"\n\nCada orden te pide confirmación en VeriQuaes, salvo que actives «1 clic». Podés quitar este permiso cuando quieras.";
         long cta=AccountInfoInteger(ACCOUNT_LOGIN);string srv=AccountInfoString(ACCOUNT_SERVER);
         int r=MessageBox(q,"Puente VQ",MB_YESNO|MB_DEFBUTTON2|(demo?MB_ICONQUESTION:MB_ICONWARNING));
         bool misma=cta==AccountInfoInteger(ACCOUNT_LOGIN)&&srv==AccountInfoString(ACCOUNT_SERVER);   // si cambió de cuenta con la pregunta abierta, no vale
         string k=(r==IDYES&&misma)?NewKey():"";
         if(r!=IDYES){g_no=GetTickCount();code=403;out="{\"ok\":false,\"no\":true,\"msg\":\"permiso rechazado\"}";}
         else if(k==""||!SaveKey(k)){code=400;out="{\"ok\":false,\"msg\":\"no pude guardar el permiso\"}";}
         else out="{\"ok\":true,\"key\":"+J(k)+"}";
         Estado();
        }
     }
   else if(path=="/unpair")
     {
      if(method!="POST"||!KeyOk(Hdr(req,"X-VQ-Token"))){code=403;out="{\"ok\":false,\"msg\":\"clave incorrecta\"}";}
      else{FileDelete(KeyFile());Estado();out="{\"ok\":true}";}
     }
   else if(path=="/order"||path=="/close"||path=="/modify"||path=="/cancel")
     {
      if(method!="POST"){code=400;out="{\"ok\":false,\"msg\":\"usar POST\"}";}
      else if(!PermitirOrdenes){code=403;out="{\"ok\":false,\"msg\":\"ordenes apagadas en el Puente (PermitirOrdenes)\"}";}
      else if(!KeyOk(Hdr(req,"X-VQ-Token"))){code=403;out="{\"ok\":false,\"auth\":false,\"msg\":\"falta el permiso para operar (o cambiaste de cuenta)\"}";}
      else if(!TerminalInfoInteger(TERMINAL_TRADE_ALLOWED)||!MQLInfoInteger(MQL_TRADE_ALLOWED)){code=403;out="{\"ok\":false,\"msg\":\"MetaTrader tiene el trading automatico apagado (boton Algo Trading)\"}";}
      else if(path=="/modify")
        {
         ulong tk=(ulong)StringToInteger(JV(body,"ticket"));
         if(!PositionSelectByTicket(tk)){code=404;out="{\"ok\":false,\"msg\":\"posicion no encontrada\"}";}
         else
           {
            int dg=(int)SymbolInfoInteger(PositionGetString(POSITION_SYMBOL),SYMBOL_DIGITS);
            double sl=StringToDouble(JV(body,"sl")),tp=StringToDouble(JV(body,"tp"));
            sl=sl>0?NormalizeDouble(sl,dg):0;tp=tp>0?NormalizeDouble(tp,dg):0;
            bool ok=g_trade.PositionModify(tk,sl,tp);
            out="{\"ok\":"+(ok&&g_trade.ResultRetcode()==TRADE_RETCODE_DONE?"true":"false")+",\"retcode\":"+IntegerToString(g_trade.ResultRetcode())+",\"msg\":"+J(g_trade.ResultRetcodeDescription())+"}";
            Print("Puente VQ: modificar ",tk," SL ",D(sl,dg)," TP ",D(tp,dg)," -> ",g_trade.ResultRetcodeDescription());
           }
        }
      else if(path=="/cancel")
        {
         ulong tk=(ulong)StringToInteger(JV(body,"ticket"));bool ok=g_trade.OrderDelete(tk);
         out="{\"ok\":"+(ok&&g_trade.ResultRetcode()==TRADE_RETCODE_DONE?"true":"false")+",\"retcode\":"+IntegerToString(g_trade.ResultRetcode())+",\"msg\":"+J(g_trade.ResultRetcodeDescription())+"}";
         Print("Puente VQ: cancelar orden pendiente ",tk," -> ",g_trade.ResultRetcodeDescription());
        }
      else if(path=="/close")
        {
         ulong tk=(ulong)StringToInteger(JV(body,"ticket"));
         if(PositionSelectByTicket(tk))g_trade.SetTypeFillingBySymbol(PositionGetString(POSITION_SYMBOL));
         bool ok=g_trade.PositionClose(tk);
         out="{\"ok\":"+(ok?"true":"false")+",\"retcode\":"+IntegerToString(g_trade.ResultRetcode())+",\"msg\":"+J(g_trade.ResultRetcodeDescription())+"}";
        }
      else
        {
         string s=JV(body,"symbol"),side=JV(body,"side");double lots=StringToDouble(JV(body,"lots")),sl=StringToDouble(JV(body,"sl")),tp=StringToDouble(JV(body,"tp"));
         if(!SymbolSelect(s,true)){code=404;out="{\"ok\":false,\"msg\":\"simbolo desconocido\"}";}
         else
           {
            out=Orden(s,side,lots,sl,tp,JV(body,"type")=="limit",StringToDouble(JV(body,"entry")),JV(body,"parts"),code);
           }
        }
     }
   else{code=404;out="{\"ok\":false,\"msg\":\"ruta desconocida\"}";}
   Reply(c,code,out,origin);
   closesocket(c);
  }
//+------------------------------------------------------------------+
