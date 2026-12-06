# 2.4 Given a scenario, analyze indicators of malicious activity
Na podstawie podanego scenariusza, zidentyfikuj i przeanalizuj czynniki wskazujące na złośliwe działania.
# Malware attacks
***Malicious software* (w skrócie *malware*), czyli złośliwe/szkodliwe oprogramowanie, definiuje ogół programów komputerowych, których celem jest zazwyczaj wyrządzenie szkód w systemie komputerowym oraz działanie na niekorzyść jego użytkowników**.

Pamiętajmy jednak, że programista to też człowiek i zdarza się jemu (lub jej) popełniać błędy, więc może dojść do sytuacji, gdzie aplikacja *niechcący narozrabia*. Oprogramowanie zawierające niezamierzone błędy (ang. *bugs*), które mogą spowodować nieplanowane szkody, nie podpada pod definicję złośliwego oprogramowania.

Istnieje wiele odmian złośliwego oprogramowania. Jedne umożliwiają zdalny dostęp do zainfekowanego systemu, inne zbierają wrażliwe dane, a jeszcze inne robią *rozpierduchę* w systemie plików.

Jak zapewne zauważycie, prawie wszystkie przedstawione niżej kategorie nachodzą na siebie w dużym stopniu. Przykładowo, w większości przypadków *ransomware* (dosłownie: program szantażujący) jest jednocześnie złośliwym oprogramowaniem szyfrującym - *cryptomalware*. Wiele wymienionych tutaj rodzajów posiada też cechy wirusa komputerowego. 

Prawdopodobne jest również ryzyko, że infekcja jednym rodzajem oprogramowania może skutkować instalacją kolejnych typów. Przykładowo, nasz system może mieć podatność (ang. *vulnerability*), którą wykorzystuje jakiś robak (*worm*). Kiedy ten dostanie się do systemu i zainstaluje bez naszej wiedzy *tylną furtkę* (*backdoor*), ktoś nam nieprzychylny (dajmy na to twórca robaka) ma od teraz zdalny dostęp do naszej maszyny. W tym momencie możliwe jest zdalne ściągnięcie i uruchomienie kolejnej porcji złośliwego kodu, który na przykład zaszyfruje nasze dane (*ransomware*) lub przyłączy nas do sieci *botnet*.
## Ransomware
W dobie powszechnej cyfryzacji, dane, które posiadamy mogą być dla nas bardzo cenne. Ważne dokumenty zapisane na dysku, nagrania z dorastającym dzieckiem czy nawet zdjęcia z wakacji są dla nas często wartościowym zasobem, którego utrata może bardzo mocno zaboleć. Nie wspominając o danych firm i innych organizacji, których utrata może doprowadzić nawet do wielomilionowych strat finansowych. Mowa tutaj o tajnych informacjach dotyczących strategii, danych osobowych klientów i pracowników (PII = *Personally Identifiable Information*) czy też danych finansowych.

Niestety, cyberprzestępcy zorientowali się, że niektórzy są w stanie słono zapłacić, żeby tylko nie utracić swoich wartościowych danych. Tak właśnie narodziło się ***ransomware*, czyli złośliwe oprogramowanie blokujące użytkownikowi dostęp do jego danych i żądające zapłaty w zamian za odblokowanie tych danych**. **Innymi słowy, jest to żądanie okupu (ang. *ransom*) w zamian za odzyskanie dostępu do swoich zasobów**. W dosłownym tłumaczeniu jest to *oprogramowanie szantażujące* lub *oprogramowanie wymuszające okup*.

Sposób działania takiego oprogramowania może być bardzo różny. Zazwyczaj jest to trojan lub robak (ang. *worm*), który dostaje się do systemu operacyjnego przez naszą nieuwagę lub niezałataną lukę bezpieczeństwa, a następnie próbuje zablokować dostęp do systemu i danych. Jednocześnie informuje nas, że trzeba będzie, kolokwialnie mówiąc, *wyskoczyć z kasy*.

Oprócz odpowiedniej techniki uniemożliwienia dostępu do danych, bardzo istotnym elementem (jeśli nie najważniejszym) jest bezpieczny dla atakującego oraz trudny do namierzenia system płatności. W związku z tym często wykorzystuje się wiadomości SMS o podwyższonej opłacie; rozwiązania typu *pre-paid* (np. [paysafecard](https://www.paysafecard.com/)) czy też popularną kryptowalutę Bitcoin (podobno niektóre firmy nawet [gromadzą środki w postaci Bitcoinów w ramach planu awaryjnego](https://bravenewcoin.com/insights/large-uk-businesses-holding-bitcoin-to-pay-ransoms)).

To w jaki sposób użytkownik zostaje *odcięty* od swoich plików zależy od rodzaju *ransomware’u*. Najprostszą formą jest założenie prostej blokady na system i wyświetlenie użytkownikowi odpowiedniej informacji o konieczności zapłaty (np. *organy ścigania Policji wykryły na tym komputerze nielegalne oprogramowanie i w związku z tym komputer został zablokowany – prosimy o uiszczenie grzywny w wysokości 1000 zł celem odblokowania systemu*).

Zazwyczaj blokada systemu polegała na podmianie ścieżki do powłoki systemu Windows (ang. *[Windows shell](https://en.wikipedia.org/wiki/Windows_shell)*), czyli bazowym programie uruchamianym tuż po zalogowaniu się użytkownika i odpowiadającym za graficzny interfejs systemu (m.in. pulpit, pasek zadań). Jeśli uruchomimy edytor rejestru systemowego (*regedit.exe*) w jednym z nowszych systemów Windows i przejdziemy do klucza `HKEY_LOCAL_MACHINE\Software\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell`, zobaczymy, że ten ma wartość `explorer.exe`. Oznacza to, że aktualną powłoką systemową jest program *[Windows File Explorer](https://en.wikipedia.org/wiki/Windows_File_Explorer)*, ale można go podmienić na inny, na przykład taki co blokuje pełne uruchomienie systemu i żąda okupu.

W skrajnych przypadkach, oprogramowanie typu *ransomware* może przyjąć formę wspomnianego wcześniej *wirusa dyskowego* i zmodyfikować główny sektor rozruchowy na dysku. W takim przypadku system operacyjny w ogóle nie będzie w stanie prawidłowo wystartować.

Stosunkowo często zdarzało się, że blokady opisane powyżej można było zdjąć, bez utraty danych, jeśli posiadało się odpowiednią wiedzę techniczną. Nawet jeśli trzeba było sformatować cały dysk celem usunięcia zainstalowanego szkodnika, to mieliśmy dostęp do naszych danych choćby za pośrednictwem systemów typu [Live CD](https://en.wikipedia.org/wiki/Live_CD) (system operacyjny na zewnętrznym nośniku danych, posiadający swój własny program rozruchowy)**. Kiedy jednak przestępcy zorientowali się, że zwykłe oszustwa ([*hoax*](https://vilya.pl/sy0-601-cheatsheet-1-1-social-engineering/#hoax)) oraz względnie proste metody blokowania dostępu do systemu stały się niewystarczające, sięgnęli po broń cięższego kalibru. Zaczęli szyfrować dane, żądając zapłaty za ich odszyfrowanie** – tak powstała kolejna forma złośliwego oprogramowania, czyli ***cryptomalware***.
## Trojan
*Timeo Danaos et dona ferentes*, czyli po łacińsku: *obawiam się Greków, nawet gdy przynoszą dary*. Tak napisał rzymski poeta Wergiliusz w swoim poemacie *Eneida*, nawiązując do fortelu przygotowanego przez Greków podczas wojny trojańskiej. Chodzi oczywiście o słynnego ***konia trojańskiego***, czyli drewnianą konstrukcję w kształcie konia, w której ukryli się greccy wojownicy, zaraz po pozornym wycofaniu się z oblężenia Troi. Obrońcy miasta, nie spodziewając się podstępu, wciągnęli konia za mury co ostatecznie doprowadziło do ich klęski. Ukryci w drewnianym koniu żołnierze otworzyli nocą bramy, tym samym umożliwiając Grekom zdobycie miasta.

Niezależnie od tego czy koń trojański istniał naprawdę, czy jest to tylko fikcja literacka, stał się tak popularny, że dzisiaj jest synonimem podarunku skrywającego zgubę i podstęp. W świecie IT określenie ***koń trojański*** (lub w skrócie ***trojan***), ma identyczne znaczenie. **Jest to złośliwe oprogramowanie, które podszywa się pod użyteczne bądź ciekawe aplikacje, ukrywając przed użytkownikiem swoje szkodliwe funkcje**. Krótko mówiąc, kiedy wydaje nam się, że właśnie instalujemy fajną grę komputerową, być może właśnie autoryzowaliśmy bezwiednie instalację złośliwego oprogramowania w naszym systemie. Co więcej, gra rzeczywiście może się uruchomić, ale równocześnie został wykonany złośliwy kod, który jest w stanie nam zaszkodzić w ten czy inny sposób.

Typowe zagrożenia związane z działalnością trojanów są następujące:
- Ukrywanie się przed oprogramowaniem antywirusowym bądź jego całkowita neutralizacja. To samo tyczy się pozostałych programów zabezpieczających (np. firewall).
- Instalacja *tylnej furtki* (ang. *backdoor*) w systemie, w celu umożliwienia bezpośredniego dostępu do zainfekowanej maszyny nieuprawnionej osobie bądź aplikacji. Dzięki takiej furtce atakujący jest w stanie uzyskać dostęp do systemu bez procesu uwierzytelnienia, co z kolei umożliwia przyłączenie zaatakowanej stacji roboczej do sieci botnet, która rozsyła spam lub przeprowadza ataki DDoS (ang. *Distributed Denial of Service*).
- Wyświetlanie niechcianych reklam, np. poprzez podmianę strony startowej w przeglądarkach internetowych lub instalację oprogramowania typu *[adware](https://en.wikipedia.org/wiki/Adware)*.
- Instalacja oprogramowania szpiegującego (ang. *spyware*) oraz wykradanie poufnych danych użytkownika.
- Działania destrukcyjne, takie jak usuwanie plików czy szyfrowanie danych (*ransomware/cryptomalware*).
- Instalacja innych typów złośliwego oprogramowania.
## Worm
W odróżnieniu od *standardowych* wirusów, **robak (ang. *worm*) jest w stanie sam się replikować, bez ingerencji użytkownika.** Innymi słowy, może pojawić się w naszym systemie, nawet jeśli nie wykonamy żadnego ruchu (otwarcie zakażonego pliku czy odwiedzenie zainfekowanej witryny).

Jest to możliwe, ponieważ **robaki wykorzystują różne niezałatane luki bezpieczeństwa w systemach operacyjnych, usługach sieciowych lub aplikacjach**. **Dzięki temu są w stanie samodzielnie rozprzestrzeniać przez sieć, od komputera do komputera**. Wystarczy, że znajdzie maszynę z odpowiednią podatnością, do wykorzystania której został zaprogramowany. Brak konieczności udziału użytkownika do dalszej ekspansji powoduje, że tego typu _szkodniki_ rozprzestrzeniają się dużo szybciej niż standardowe wirusy.

Jako że robaki rozprzestrzeniają się głównie przez sieć, mogą być w pewnych przypadkach powstrzymane, oprócz oprogramowania antywirusowego, przez zapory sieciowe (ang. _firewalls_) oraz przez systemy wykrywania/prewencji włamań IDS/IPS.
## Spyware
***Spyware*, czyli programy szpiegujące zbierające dane użytkownika bez jego wiedzy**. Może to być zwyczajne śledzenie poczynań (np. poprzez rejestrowanie naciśniętych klawiszy) celem zbudowania profilu, który później zostanie sprzedany nieuczciwym reklamodawcom, a w ekstremalnych przypadkach kradzież poufnych informacji, takich jak dane logowania. Do szpiegowania również można wykorzystać technikę [*browser hijacking*](https://en.wikipedia.org/wiki/Browser_hijacking).
## Bloatware
TBD
## Virus
Istnieje wiele odmian złośliwego oprogramowania, które można podpiąć pod definicję wirusa komputerowego, ale mają jednak pewne cechy charakterystyczne, pozwalające na umieszczenie ich w osobnej kategorii. **Wirus komputerowy** jest natomiast pojęciem bardzo ogólnym.

Wirusem nazywamy złośliwe oprogramowanie, które jest w stanie **samodzielnie się powielać poprzez infekowanie innych plików, ale do zainicjowania procesu replikacji i wykonania pozostałych wpisanych procedur wymagane jest działanie użytkownika**, takie jak np. uruchomienie zainfekowanego pliku. Ręczna interwencja jest elementem odróżniającym wirusy od robaków komputerowych (ang. *worms*), które potrafią rozprzestrzeniać się bez udziału użytkownika.

To do czego wirus jest zdolny (oprócz replikacji) zależy od intencji, umiejętności i wyobraźni jego autora. Niektóre wirusy cechują się bardzo małą szkodliwością, ponieważ zostały napisane tylko dla zabawy lub ewentualnie ich celem jest wyświetlanie irytujących reklam ([*adware*](https://en.wikipedia.org/wiki/Adware)). W takim przypadku, jesteśmy narażeni jedynie na zauważalny spadek wydajności systemu.

Inne wirusy mogą się dobrze przed nami ukryć oraz zbierać o nas informacje, wliczając te wrażliwe, bez naszej wiedzy (*spyware*). Dlatego tak istotne jest korzystanie z dobrego antywirusa z aktualną bazą danych - bez tego możemy przez bardzo długi okres nie zorientować, że nasz system jest zainfekowany, a my jesteśmy pod stałą obserwacją. Oczywiście należy pamiętać o tym, że nawet najlepszy antywirus na rynku może okazać się niewystarczający jeśli *złapiemy* całkiem nowego wirusa, którego sygnatury jeszcze nie zostały rozpracowane przez specjalistów.

Kolejną grupę stanowią wirusy o bardzo wysokim stopniu złośliwości, które są w stanie spowodować nieodwracalne szkody, takie jak zniszczenie lub zaszyfrowanie naszych danych. Dawniej, niektóre wirusy mogły doprowadzić nawet do problemów ze sprzętem (ang. *hardware*) -  więcej informacji na ten temat można znaleźć w tym artykule: [Can a virus damage computer hardware?](https://www.computerhope.com/issues/ch001119.htm).

Niektóre źródła podają również osobną kategorię na wirusy infekujące telefony komórkowe lub inne urządzenia mobilne, jednak taka klasyfikacja jest niezbyt dokładna. Oczywiście, istnieje złośliwe oprogramowanie dedykowane na urządzenia mobilne (np. oprogramowanie szpiegujące), ale nie spełnia ono kryteriów wirusa komputerowego.

Poniżej znajdziemy próbę sklasyfikowania wirusów, opierając się o zasady ich funkcjonowania. Należy jednak pamiętać, że konkretny wirus, w wielu przypadkach, zalicza się do więcej niż jednej kategorii.
### Wirusy plikowe/aplikacji
Ich działanie polega na dopisywaniu swojego kodu do istniejących plików wykonywalnych lub całkowitym nadpisywaniu tych plików (w takim przypadku oryginalna zawartość pliku jest raczej nie do odzyskania). Po uruchomieniu zainfekowanego pliku wirus rozpoczyna wykonywanie swoich zaprogramowanych procedur.

Same wirusy plikowe można podzielić na podkategorie, określające w jaki sposób kod wirusa jest dopisywany do oryginalnego pliku (np. na jego końcu, w nagłówku etc.), ale jest to temat mocno wykraczający poza podstawy wymagane na egzaminie, więc tylko o tym wspominam.

Ciekawostką jest fakt, że modyfikacja infekowanych plików może znacząco zwiększyć ich rozmiar, więc za dobrze napisane wirusy uważa się takie, które wykonują swoje zadania zachowując jednocześnie niewielki rozmiar (przy użyciu mniejszej ilości kodu).
### Wirusy dyskowe/sektorów rozruchowych
Dzisiaj już rzadko spotykane wirusy, które zamiast modyfikować pliki, zapisują się w [sektorach rozruchowych](https://en.wikipedia.org/wiki/Boot_sector) (ang. *boot sectors*) nośników pamięci. Wirus aktywuje się w chwili odczytania zawartości zainfekowanego sektora, np. podczas uruchamiania się systemu operacyjnego komputera.
### Wirusy skryptowe
Ta kategoria obejmuje **wirusy napisane w językach skryptowych**, takich jak *JavaScript* (JS), *Visual Basic Script* (VBS), *Visual Basic for Application* (VBA) czy nawet *Python*. Generalnie dużo prościej jest stworzyć takiego wirusa, w porównaniu z opisanymi wcześniej wirusami plikowymi, ponieważ tutaj **operujemy językiem wysokiego poziomu, który jest interpretowany, a nie kompilowany**. 

Oznacza to, że do *zarażenia* innych plików skryptowych nie musimy znać struktury binarnych plików wykonywalnych, ponieważ pliki skryptowe zawierają jawny tekst (kod skryptu). Wystarczy więc *dokleić* złośliwy kod (również w postaci tekstowej) do zawartości wybranych skryptów.

Niektórzy mogą zastanawiać się, w jaki sposób zwykły skrypt JS może nam zaszkodzić - przecież taki kod jest wykonywany tylko w kontekście przeglądarki. Okazuje się, że niekoniecznie. Nawet pomijając fakt, że przeglądarka może mieć pewne podatności, które umożliwią *przebicie się* do systemu, to w systemie Windows funkcjonuje usługa o nazwie [Windows Script Host](https://en.wikipedia.org/wiki/Windows_Script_Host). Jest to systemowe środowisko do interpretacji i uruchamiania skryptów w określonych językach – domyślnie są to VBS (*Visual Basic Script*) oraz JScript (odmiana JavaScript opracowana przez Microsoft). Teoretycznie jest to usługa rzadko wykorzystywana i może stanowić poważne zagrożenie bezpieczeństwa, dlatego często zaleca się jej [wyłączenie](https://pl.ccm.net/faq/8621-jak-wylaczyc-windows-script-host).

Na końcu warto wspomnieć o **wirusach makr** (tzw. *makrowirusach*), które działają wewnątrz środowiska innego programu. Bardzo często rozbudowane aplikacje umożliwiają swoim użytkownikom rozszerzenie funkcjonalności za pomocą wybranego języka skryptowego. Taki skrypt, rozszerzający funkcjonalność podstawową, nazywamy *makrem*. Najbardziej popularne są złośliwe makra napisane w języku VBA (*Visual Basic for Application*), rezydujące w dokumentach pakietu MS Office (dokumenty Word, arkusze kalkulacyjne Excel, prezentacje PowerPoint itp.).
### Wirusy nierezydentne
W przypadku wirusów nierezydentnych (ang. *non-resident virus*), **po uruchomieniu zainfekowanego pliku, kod wirusa *ładuje się* do pamięci operacyjnej, uruchamia się i wyszukuje kolejne obiekty do zarażenia, przeszukując drzewo katalogów w naszym systemie. Po wykonaniu swoich czynności, sterowanie jest przekazywane z powrotem do zainfekowanej aplikacji** - nosiciela (ang. *host application*). 

**Wirus wykonuje swoje instrukcje tak długo, jak długo w pamięci działa proces oryginalnej aplikacji**. Ponieważ kod wirusa wykonuje się przed startem pierwotnej aplikacji, często możemy zauważyć duże opóźnienia zanim właściwy program się uruchomi. Poza tym, możemy również odnotować wzmożoną aktywności nośników danych, ponieważ wirus infekuje inne pliki znalezione na dysku.
### Wirusy rezydentne
**Wirus rezydentny** (ang. *resident virus*) charakteryzuje się bardziej wyrafinowaną techniką działania. W odróżnieniu od wirusa nierezydentnego, ten **rezyduje w pamięci RAM jako proces w tle**, nawet po zakończeniu działania oryginalnego programu i korzysta z systemu przerwań (podobnie jak [programy rezydentne TSR](https://en.wikipedia.org/wiki/Terminate-and-stay-resident_program)).

Dzięki tej technice jest w stanie ukryć swój kod przed programami zarządzającymi pamięcią. Warto jeszcze dodać, nie wchodząc w szczegóły techniczne, że wirusy rezydentne można podzielić na ***szybkie*** (ang. *fast infectors*), których celem jest jak najszybsze zainfekowanie jak największej ilości plików, oraz ***wolne*** (ang. *slow infectors*), którym zależy na jak najdłuższym unikaniu wykrycia kosztem szybkości rozprzestrzeniania się infekcji.
### Fileless virus
W dosłownym tłumaczeniu jest to *wirus bezplikowy* (ang. *fileless virus*). **W odróżnieniu od standardowych wirusów, opisanych powyżej, ten nie zaraża plików zapisanych na fizycznym nośniku danych i jest obecny jedynie w pamięci operacyjnej RAM**, przez co jest bardzo trudny do wykrycia, nawet przez oprogramowanie antywirusowe.

Na pierwszy rzut oka jest bardzo podobny do wirusów rezydentnych, gdyż one również działają w pamięci operacyjnej, niezależnie od zarażonej aplikacji bazowej (*host application*). Istotną różnicą jest jednak fakt, że **wirusy *bezplikowe* w ogóle nie infekują fizycznych plików**.

Określenie *bezplikowy* (ang. *fileless*) sugeruje, że wirus tego typu nie potrzebuje żadnych plików do swojego działania. To stwierdzenie nie jest do końca prawdziwe (podobnie jak [*serverless computing*](https://www.computerworld.pl/news/Serverless-computing-Mniej-administratorow-wiecej-programistow,416692.html) nie oznacza braku serwerów :)).

O ile sam kod wirusa nie musi być zapisany w żadnym pliku, to jednak coś musi umieścić jego kod w pamięci operacyjnej celem wykonania. Wspomniane _coś_ to zazwyczaj zaufana aplikacja (plik wykonywalny), która została w podstępny sposób wykorzystana do ściągnięcia i uruchomienia złośliwego kodu, bez jego zapisywania. Jest to również przyczyna tego, że ten rodzaj złośliwego oprogramowania jest bardzo trudny do zidentyfikowania - antywirus nie wykryje zainfekowanych plików, bo ich po prostu nie ma, a w systemowym menadżerze zadań będzie widoczny jedynie proces zaufanej aplikacji, bez informacji jakie procedury tak naprawdę wykonuje.

Teoretycznie ten typ wirusa może pojawić się w każdym systemie operacyjnym, jednak znacznie **częściej atakowany jest system Microsoft Windows**. Pomijając fakt, że jest najpopularniejszym systemem operacyjnym wśród *zwykłych* użytkowników, posiada on potężne narzędzie w postaci interpretera poleceń **PowerShell** (**PS**), który umożliwia niemalże pełną kontrolę nad systemem wyłącznie za pomocą interfejsu tekstowego (pojedyncze polecenia oraz skrypty).

To wszystko powoduje, że PowerShell jest idealnym kandydatem do aplikacji będącej nośnikiem złośliwego kodu. Nie dość, że za pomocą poleceń PS można zrobić prawie wszystko, to jeszcze na liście menadżera zadań będzie widoczny tylko niepozorny proces _Windows PowerShell_, nawet jeśli właśnie wykonuje złośliwy skrypt w pamięci.

Okazuje się, że koncepcja takich wirusów nie jest nowa, a ich popularność wzrosła w roku 2017. Stało się to za sprawą rozwoju narzędzi, które znacznie ułatwiły ataki tego typu. Przykładem takiego narzędzia jest framework [Empire](https://github.com/BC-SECURITY/Empire) (wcześniej [PowerShell Empire](https://www.youtube.com/watch?v=IefYMsEFyWU)), automatyzujący szereg czynności wykonywanych już po włamaniu (ang. *post-exploitation*), czy też [PowerSploit](https://gitlab.com/kalilinux/packages/powersploit), który agreguje różne moduły PowerShell przydatne podczas testów penetracyjnych.

Przyjrzyjmy się teraz w jaki sposób można *złapać* wirusa *bezplikowego*, na przykładzie systemu operacyjnego Windows z wykorzystaniem możliwości PowerShell:
1. Zakładając, że jesteśmy na tyle ostrożni, żeby nie uruchamiać od razu skryptów PS (`*.ps1`) nieznanego pochodzenia, atakujący (*bad actor*) musi nas najpierw zwabić w pułapkę. Na przykład za pomocą ataku phishingowego może nas skłonić do odwiedzenia określonej witryny internetowej.
2. Strona docelowa zawiera złośliwe oprogramowanie, które jest w stanie wykorzystać luki bezpieczeństwa w naszej przeglądarce internetowej bądź we wtyczkach przez nią używanych (szczególnie kiedy z uporem maniaka wciąż używamy przestarzałych technologii, takich jak Adobe Flash Player czy kontrolki ActiveX). W przypadku krytycznej podatności, jaką jest możliwość zdalnego wykonania kodu (RCE = *Remote Code Execution*), exploit będzie w stanie uruchomić proces PS z zestawem poleceń, które np. ściągną właściwy złośliwy skrypt i od razu wykonają polecenia w nim zawarte. Innymi słowy, wirus rezyduje już w pamięci i realizuje swoje procedury.
3. Ponieważ kod wirusa znajduje się tylko w pamięci, to po wyłączeniu systemu operacyjnego po prostu zniknie, więc musi sobie jakoś zapewnić przetrwanie. Dlatego zazwyczaj taki wirus modyfikuje rejestr systemu i dopisuje swój kod do autostartu. Jeśli jest stosunkowo krótki, to może umieścić swoje procedury w kluczu rejestru, ale w przypadku bardziej rozbudowanego kodu może ukryć się gdzieś na dysku w postaci skryptu uruchamianego podczas startu systemu. Taki skrypt nie jest tym samym co zarażony plik, więc dalej umownie traktujemy to jako *fileless malware*.
4. Przy starcie systemu zapisany wcześniej kod wirusa ponownie uruchamia się jako skrypt PowerShell, kontynuując swoją destruktywną działalność.

Ponieważ ataki tego typu stały się charakterystyczne dla systemu Windows, Microsoft specjalnie dostosował swojego wbudowanego w system antywirusa *Windows Defender*, żeby ten był w stanie wykrywać podejrzane czynności w skryptach PowerShell oraz w usłudze [WMI (*Windows Management Instrumentation*)](https://docs.microsoft.com/en-us/windows/win32/wmisdk/wmi-start-page), oferującej zdalne zarządzanie systemem.

Dodatkowo, dla interpretera PowerShell można skonfigurować tzw. [polityki wykonania](https://docs.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-7.2) (ang. *execution policies*), czyli mechanizmy bezpieczeństwa, które są w stanie kontrolować warunki w jakich PS ładuje pliki konfiguracyjne i uruchamia skrypty (np. w przypadku osobistych wersji systemu Windows, domyślna polityka to [*Restricted*](https://docs.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_execution_policies?view=powershell-7.2#restricted), która zezwala jedynie na uruchamianie pojedynczych poleceń, ale blokuje wykonanie jakiegokolwiek skryptu).
## Keylogger
*Keylogger* jest **oprogramowaniem lub urządzeniem, które przechwytuje i zapisuje klawisze naciśnięte przez użytkownika**. W przypadku programowego keyloggera jest on najczęściej zaimplementowany jako część innego złośliwego oprogramowania, takiego jak trojan czy *spyware*.

Keyloggery sprzętowe przyjmują postać niewielkiego urządzenia USB w formie *przejściówki*, którą wpina się między klawiaturę i port USB. Takie urządzenie zapisuje później wciskane klawisze w swojej pamięci i/lub wysyła zapisane informacje drogą radiową.
## Logic bomb
Bomba logiczna (ang. *logic bomb*) to **kawałek złośliwego kodu, który wykonuje się jeśli zostanie spełniony warunek określony przez jego twórcę**. Najczęściej spotyka się bomby z *zapalnikiem czasowym*, tj. kod wykonuje się po określonym czasie lub danego dnia (np. w Prima Aprilis), ale nie jest to regułą. **Tak naprawdę warunek oraz działanie kodu mogą być dowolne**. Przykładowo, niezadowolony pracownik organizacji umieszcza w kodzie produkcyjnym polecenie usunięcia krytycznych danych z bazy, które zostanie wykonane jak tylko ten pracownik zostanie zwolniony.

Bomba logiczna może być częścią znanego wirusa lub robaka, ale wcale nie musi - może to być kawałek złośliwego kodu zapisany gdzieś w systemie przez nieuczciwego programistę. W tym drugim przypadku bomba logiczna jest bardzo trudna do wykrycia, ponieważ oprogramowanie zwalczające malware nie będzie posiadało odpowiednich sygnatur. Dodatkowo, złośliwy kod może sam się usunąć zaraz po wykonaniu, co praktycznie uniemożliwia analizę _post mortem_. Mimo wszystko są pewne czynności, które warto wdrożyć w naszej organizacji, żeby ograniczyć ryzyko _wybuchu_:
- Przemyślane procedury przeglądu i kontroli poszczególnych elementów systemu, zarówno automatyczne jak i ręczne.
- Sumienne wykonywanie przeglądu kodu (ang. *code review*) przez doświadczonych programistów podczas procesu wytwarzania oprogramowania.
- Stosowanie zasady najmniejszego uprzywilejowania (ang. *principle of least privilege*), polegającą na przyznawaniu tylko takich uprawnień, jakich rzeczywiście potrzebuje użytkownik i nic ponad to. Co prawda raczej nie zapobiegnie to utworzeniu bomby logicznej przez wkurzonego pracownika, ale może znacząco ograniczyć skutki jej działania.

Przykład z życia wzięty: [Siemens contractor pleads guilty to planting logic bomb in company spreadsheets](https://www.zdnet.com/article/siemens-contractor-pleads-guilty-to-planting-logic-bomb-in-company-spreadsheets/) - pewien pracownik kontraktowy Siemensa stworzył bombę logiczną, która po pewnym czasie powodowała problemy z ważnym arkuszem kalkulacyjnym. Kiedy to nastąpiło, wspomniany pracownik był wzywany do pozbycia się problemu (oczywiście odpłatnie). Proceder trwał 2 lata zanim został zauważony.
## Rootkit
TBD
## Jak się bronić?
Jak widać powyżej, istnieje wiele sposobów na to, żeby złośliwe oprogramowanie znalazło się w naszym systemie, szczególnie jeśli postępujemy nierozważnie. Kiedy już coś *złapiemy*, istnieje szansa na pozbycie się intruza za pomocą programów antywirusowych bądź specjalistycznych aplikacji nastawionych na usunięcie konkretnego typu złośliwego oprogramowania. Niestety, niektórych szkód praktycznie nie da się naprawić (np. permanentnej utraty danych), dlatego **najważniejsza jest profilaktyka**. Na szczęście jest wiele technik obrony, których stosowanie bardzo mocno minimalizuje ryzyko infekcji.

**Nigdy nie klikajmy w podejrzane linki czy okienka pop-up ani nie otwierajmy załączników w wiadomościach email niewiadomego pochodzenia**. Oczywiście to samo tyczy się ściągania i uruchamiania plików z podejrzanych stron internetowych oraz otwierania plików MS Office nieznanego pochodzenia (ze względu na potencjalnie szkodliwe makra VBA).

**Unikajmy odwiedzania podejrzanych stron internetowych** – może się okazać, że nawet bez ściągania czy otwierania podejrzanych plików zostaniemy zainfekowani, bo nasza przeglądarka ma akurat niezałataną lukę bezpieczeństwa.

**Dbajmy o to, żeby oprogramowanie, z którego korzystamy (system operacyjny i aplikacje) było na bieżąco aktualizowane**. Luki w oprogramowaniu są znajdowane niemalże codziennie i dlatego twórcy tegoż oprogramowania (no, przynajmniej ci porządni) dbają o to, żeby te luki jak najszybciej załatać. W zależności od stopnia zagrożenia płynącego z określonej podatności, poprawki mogą pojawić się przy okazji *wypuszczenia* kolejnej wersji (ang. *release*) bądź, jeśli luka jest krytyczna, w postaci łatek (ang. *patch*) do bieżącej wersji.

**Zawsze zwracajmy uwagę na to, co jest instalowane podczas procesu instalacji jakiegokolwiek oprogramowania**. Wiem, że i tak prawie nikt nie czyta treści licencji ([EULA](https://en.wikipedia.org/wiki/End-user_license_agreement)), ale powinniśmy przynajmniej zapoznać się z podstawowymi informacjami pojawiającymi się w oknach instalacyjnych, zanim klikniemy *Dalej* lub *Zgadzam się*. **Poza tym, instalujmy oprogramowanie tylko z zaufanych źródeł**.

**Nawet jeśli otrzymaliśmy pliki z zaufanego źródła, miejmy na uwadze, że to zaufane źródło mogło zostać wcześniej skompromitowane**. Na przykład, możemy otrzymać wiadomość z plikiem od naszego znajomego, który nawet nie wie, że sam padł ofiarą ataku (wiadomość mogła zostać wysłana bez jego wiedzy). Jeśli treść takiej wiadomości wzbudza nasze podejrzenia, powinniśmy niezwłocznie skontaktować się bezpośrednio z nadawcą i potwierdzić, czy rzeczywiście wiadomość została wysłana przez tegoż nadawcę.

Pamiętajmy również, że możemy paść ofiarą techniki [zatrutego wodopoju (ang. *watering hole attack*)](https://vilya.pl/sy0-601-cheatsheet-1-1-social-engineering/#watering-hole-attack). Kiedy jakieś pliki, pomimo znanego pochodzenia, wzbudzają u nas podejrzenia możemy je zweryfikować za pomocą następujących narzędzi:
- [Sandboxie](https://sandboxie-plus.com/) - oprogramowanie dla systemu Windows, które tworzy wyizolowane środowisko uruchomieniowe (ang. *sandbox*), dzięki czemu uruchomione aplikacje nie wpływają na nasz bazowy system operacyjny.
- [VirusTotal](https://www.virustotal.com/) – serwis internetowy, który umożliwia przeskanowanie określonych plików pod kątem obecności złośliwego oprogramowania.

**Zainstalujmy sprawdzone oprogramowanie antywirusowe i upewnijmy się, że baza sygnatur (na podstawie sygnatur antywirus jest w stanie zidentyfikować znane złośliwe oprogramowanie) jest na bieżąco aktualizowana**. Nowoczesne antywirusy są w stanie automatycznie skanować pojedyncze pliki i dzięki temu mogą zablokować złośliwy kod, zanim jeszcze ten zostanie uruchomiony. **Dobrze jest też co jakiś czas uruchomić pełne skanowanie systemu**.

Klasyczne oprogramowanie antywirusowe oprócz bazy sygnatur posiada jeszcze **bazę zachowań i cech charakterystycznych** złośliwego oprogramowania. Innymi słowy, oprócz identyfikowania malware’u na podstawie ciągu bajtów, który można de facto łatwo zmodyfikować nadając mu zupełnie nową sygnaturę, antywirusy testują podejrzaną aplikację pod kątem różnych aktywności uważanych za szkodliwe. Takie podejście nazywamy **heurystyką**, czyli łączeniem pewnych faktów, żeby dojść do określonych wniosków.

**Używajmy zapory sieciowej (*firewall*) do filtrowania ruchu sieciowego**. O ile administratorom sieci raczej nie trzeba o tym przypominać, to część użytkowników desktopowych systemów operacyjnych może nawet nie wiedzieć o istnieniu takiego narzędzia.

W skrócie: **firewall** **jest systemem ochrony, sprzętowym bądź w formie oprogramowania, który monitoruje oraz kontroluje ruch sieciowy (zarówno przychodzący jak i wychodzący) pomiędzy określonymi węzłami sieci**. Na przykład między siecią lokalną LAN a siecią publiczną, taką jak Internet. Z kolei prywatne zapory sieciowe, instalowane na pojedynczych stacjach roboczych, nadzorują wszystkie połączenia wychodzące i przychodzące do danej stacji roboczej.

Jeśli chodzi o zasadę działania zapory sieciowej to pamiętajmy, że jej głównym zadaniem nie jest wykrywanie i eliminowanie złośliwego oprogramowania (od tego są antywirusy). **Firewall kontroluje jedynie ruch sieciowy na podstawie zdefiniowanych reguł, które albo zezwalają na połączenie, albo je blokują**. Każde połączenie (wychodzące bądź przychodzące) jest *przepuszczane* przez listę reguł, które określają z jakimi adresami IP można nawiązać połączenie, jakie porty sieciowe są otwarte na połączenia z zewnątrz, czy dana aplikacja jest w ogóle uprawniona do nawiązywania połączeń zewnętrznych etc.

No dobrze, ale jak to ma nas ochronić przed złośliwym oprogramowaniem? Faktem jest, że **firewall raczej nie uchroni nas przed zainstalowaniem malware’u, ale może nas powiadomić kiedy szkodliwy kod będzie próbował nawiązać jakieś nieautoryzowane połączenie z siecią i je zablokować**. Dzięki temu będziemy w stanie zapobiec wielu nieprzyjemnym skutkom działania szkodliwego oprogramowania.

Wracając do prywatnych narzędzi, to od dłuższego czasu systemy operacyjne Windows mają wbudowaną zaporę sieciową ([Windows Firewall](https://en.wikipedia.org/wiki/Windows_Firewall)), która jest domyślnie włączona. W systemie Linux mamy do wyboru m.in. [iptables](https://en.wikipedia.org/wiki/Iptables). System spod znaku nadgryzionego jabłka (Mac OS X) też nie jest gorszy: [About the application firewall](https://support.apple.com/en-us/HT201642).

Bardziej wysublimowaną metodą jest stosowanie systemów prewencyjnych, takich jak **IDS** (*Intrusion Detection System*) oraz **IPS** (*Intrusion Prevention System*). Podobnie jak w przypadku zapory sieciowej, ich podstawową funkcją nie jest wykrywanie i eliminacja złośliwego oprogramowania, ale jak najbardziej mogą pomóc w jego zwalczaniu.

W teorii, zarówno firewall jak i tego typu systemy, są w stanie zabezpieczyć nas przed złośliwym oprogramowaniem, nawet jeśli bazy aplikacji antywirusowych nie posiadają jeszcze aktualnych sygnatur (np. w przypadku całkowicie nowego wirusa). Zaletą tych systemów jest fakt, że analizują one to co dzieje się w sieci, a nie to jak zbudowane jest oprogramowanie.

**Pamiętajmy o regularnym wykonywaniu kopii zapasowych (ang. *backup*) naszych najważniejszych danych**. Kiedy wszystkie powyższe metody zawiodą, przynajmniej będziemy w stanie odzyskać cenne dla nas informacje. W myśl zasady: *nie trzymaj wszystkich jajek w jednym koszyku*, powinniśmy również przechowywać nasze backupy w różnych, niezależnych od siebie miejscach (np. zewnętrzny dysk SSD, który zazwyczaj nie jest podłączony do żadnej z naszych stacji roboczych).
# Application attacks
**Ataki na aplikacje** wykorzystują błędy w sposobie, w jaki program przyjmuje, sprawdza i przetwarza dane. Najczęściej chodzi o aplikacje webowe, ale te same mechanizmy dotyczą programów na komputerach, telefonach czy urządzeniach IoT. Łączy je jedno: **aplikacja ufa danym, którym nie powinna ufać**, albo pozwala użytkownikowi zrobić coś, do czego nie ma uprawnień.

Na egzaminie te ataki pojawiają się zwykle w scenariuszach z fragmentem logu, adresem URL albo danymi wpisanymi w formularz. Warto więc zapamiętać, **jak wygląda ślad** każdego z nich.
## Injection
**Atak typu *injection* (wstrzykiwanie) polega na umieszczeniu w danych wejściowych fragmentu kodu lub polecenia, które aplikacja wykona tak, jakby było częścią jej własnej logiki.** Dzieje się tak, gdy program łączy dane od użytkownika bezpośrednio z zapytaniem do bazy, poleceniem systemowym czy innym interpretowanym tekstem, zamiast traktować je wyłącznie jako dane.

Najważniejsze odmiany:
- ***SQL injection*** (SQLi) – dane wpisane w formularz trafiają do zapytania SQL (ang. *Structured Query Language*, język zapytań do baz danych). Klasycznym przykładem jest wpisanie w polu logowania `' OR '1'='1`, które zmienia warunek w zapytaniu tak, że zawsze jest prawdziwy. Skutek: logowanie bez hasła albo odczyt całej bazy.
- ***Command injection*** – dane trafiają do polecenia systemu operacyjnego. Jeśli aplikacja wywołuje np. `ping` z adresem podanym przez użytkownika, to dopisanie `; cat /etc/passwd` może uruchomić dodatkowe polecenie.
- **XSS** (ang. *Cross-Site Scripting*) – złośliwy skrypt JavaScript trafia na stronę i uruchamia się w przeglądarkach innych użytkowników, np. kradnąc ich **ciasteczka sesyjne** (ang. *session cookies*).
- ***LDAP injection*** i ***XML injection*** – ta sama idea w zapytaniach do usług katalogowych (LDAP, ang. *Lightweight Directory Access Protocol*) i w danych XML.
- ***Log injection*** – wstrzyknięcie fałszywych wpisów do logów, żeby zatrzeć ślady albo zmylić analityka.

**Jak to rozpoznać:** w logach serwera WWW lub bazy danych pojawiają się znaki i słowa, których normalny użytkownik nie wpisuje: apostrofy, `OR 1=1`, `UNION SELECT`, `--`, `<script>`, średniki i znaki `|` w parametrach, a także komunikaty o błędach składni SQL.

**Jak się bronić:** walidacja danych wejściowych, zapytania parametryzowane (ang. *prepared statements*), kodowanie danych wyświetlanych na stronie, zasada najmniejszych uprawnień dla konta, z którego aplikacja łączy się z bazą, oraz WAF (ang. *Web Application Firewall*), czyli firewall analizujący ruch do aplikacji webowych.
## Buffer overflow
**Przepełnienie bufora** (ang. *buffer overflow*) to **zapisanie do obszaru pamięci (bufora) większej ilości danych, niż program na nie przewidział**. Nadmiarowe dane nadpisują sąsiednią pamięć, w tym informacje sterujące działaniem programu. Mechanizm tej podatności opisuje szczegółowo punkt [2.3 Buffer overflow](2-3-vulnerability-types.md#buffer-overflow). Tutaj skupiamy się na ataku i jego śladach.

Atakujący wysyła specjalnie przygotowane, zbyt długie dane, np. bardzo długi ciąg w polu formularza, nagłówku HTTP czy pliku. W najprostszym przypadku program przestaje działać (odmowa usługi). W poważniejszym atakujący podmienia adres powrotu funkcji i przejmuje sterowanie programem, czyli **zdalnie wykonuje własny kod** (ang. *Remote Code Execution*, RCE).

**Jak to rozpoznać:** nagłe awarie i restarty usługi, wpisy o naruszeniu ochrony pamięci (np. *segmentation fault*, *access violation*), w logach bardzo długie ciągi powtarzających się znaków (np. `AAAAAAAA…`) albo nietypowe bajty w danych wejściowych.

**Jak się bronić:** aktualizacje oprogramowania, języki programowania z automatycznym zarządzaniem pamięcią oraz mechanizmy ochrony pamięci systemu, takie jak DEP (ang. *Data Execution Prevention*) i ASLR (ang. *Address Space Layout Randomization*), opisane w 2.3.
## Replay
***Replay attack*** (atak powtórzeniowy) polega na tym, że **atakujący przechwytuje prawidłowe dane uwierzytelniające lub prawidłową transmisję, a potem odtwarza je ponownie**, żeby podszyć się pod ofiarę. Nie musi znać hasła ani łamać szyfrowania: wystarczy, że system przyjmie tę samą wiadomość drugi raz.

Przykłady:
- przechwycenie **ciasteczka sesyjnego** i użycie go we własnej przeglądarce, co daje dostęp do zalogowanego konta (ang. *session hijacking*);
- ***pass-the-hash*** – w sieciach Windows atakujący zdobywa skrót hasła (ang. *hash*) i używa go do logowania bez znajomości samego hasła;
- nagranie sygnału starego pilota do bramy, który za każdym razem wysyła ten sam kod, i odtworzenie go później.

**Jak to rozpoznać:** ta sama sesja lub ten sam token używany z dwóch różnych adresów IP albo urządzeń, logowanie bez wcześniejszego podania hasła, powtarzające się identyczne żądania w krótkim czasie.

**Jak się bronić:** szyfrowanie transmisji (TLS, ang. *Transport Layer Security*), znaczniki czasu i jednorazowe wartości (ang. *nonce*) dołączane do każdej wiadomości, krótki czas ważności sesji i tokenów, kody zmienne (ang. *rolling codes*) w pilotach oraz MFA (uwierzytelnianie wieloskładnikowe).
## Privilege escalation
**Podwyższenie uprawnień** (ang. *privilege escalation*, często też „eskalacja uprawnień”) to **uzyskanie przez atakującego wyższych uprawnień, niż przyznano kontu, z którego korzysta**. Zwykle jest to drugi krok ataku: najpierw napastnik dostaje się do systemu jako zwykły użytkownik, a potem szuka sposobu, żeby zostać administratorem.

Wyróżniamy dwa kierunki:
- **pionowe** (ang. *vertical*) – ze zwykłego użytkownika na administratora, *root* albo konto SYSTEM;
- **poziome** (ang. *horizontal*) – na konto innego użytkownika o podobnych uprawnieniach, np. dostęp do cudzej skrzynki pocztowej czy cudzego konta w sklepie internetowym.

Przykładem jest podatność **PrintNightmare** z 2021 r. w usłudze drukowania Windows. Pozwalała zwykłemu użytkownikowi uzyskać najwyższe uprawnienia w systemie, a w niektórych konfiguracjach także zdalnie wykonać kod.

**Jak to rozpoznać:** zwykłe konto nagle dodane do grupy administratorów, nowe konta uprzywilejowane, których nikt nie zakładał, uruchamianie narzędzi administracyjnych przez użytkowników, którzy ich nie potrzebują, zmiany uprawnień do plików systemowych.

**Jak się bronić:** zasada najmniejszych uprawnień, szybkie instalowanie łatek, monitorowanie zmian w grupach uprzywilejowanych oraz ochrona punktów końcowych, np. EDR (ang. *Endpoint Detection and Response*).
## Forgery
**Ataki typu *forgery* (fałszowanie żądań) polegają na tym, że atakujący nakłania aplikację albo przeglądarkę ofiary do wysłania żądania, którego ofiara nie zamierzała wysłać.** Żądanie wygląda na prawidłowe, bo pochodzi z zaufanego miejsca. Egzamin wymienia dwie odmiany:
- **CSRF** (ang. *Cross-Site Request Forgery*) – ofiara jest zalogowana w serwisie, np. w bankowości internetowej, i otwiera stronę przygotowaną przez atakującego. Ta strona po cichu wysyła do serwisu żądanie, np. zmiany adresu e-mail albo przelewu. Przeglądarka dołącza do niego ciasteczka sesyjne ofiary, więc serwis uznaje je za prawidłowe.
- **SSRF** (ang. *Server-Side Request Forgery*) – atakujący nakłania **serwer** do wysłania żądania w jego imieniu, najczęściej do zasobów wewnętrznych, niedostępnych z internetu. Głośnym przykładem jest wyciek danych z banku Capital One w 2019 r.: przez SSRF atakująca pobrała z wewnętrznej usługi chmury AWS dane uwierzytelniające, a potem dane ponad 100 milionów klientów.

**Jak to rozpoznać:** w przypadku CSRF – zmiany na kontach, których użytkownicy nie wykonywali, żądania z nietypowym nagłówkiem *Referer* (adresem strony, z której przyszło żądanie). W przypadku SSRF – serwer aplikacji łączący się z adresami wewnętrznymi (np. `127.0.0.1`, `169.254.169.254`) lub parametry zawierające adresy URL.

**Jak się bronić:** tokeny anty-CSRF dołączane do formularzy, ciasteczka z atrybutem *SameSite*, ponowne pytanie o hasło przy ważnych operacjach; przy SSRF – lista dozwolonych adresów (*allow list*), blokowanie połączeń serwera do sieci wewnętrznej i usług metadanych chmury.
## Directory traversal
***Path traversal*** (inaczej *directory traversal*, przechodzenie po katalogach) to **atak, w którym atakujący, manipulując ścieżką do pliku, wychodzi poza katalog udostępniony przez aplikację i odczytuje pliki, do których nie powinien mieć dostępu**. Wykorzystuje do tego zapis `../`, który oznacza „katalog wyżej”.

Przykład: sklep pokazuje zdjęcie produktu pod adresem `/obraz?plik=buty.jpg`. Atakujący wpisuje `/obraz?plik=../../../etc/passwd` i jeśli aplikacja nie sprawdza ścieżki, serwer zwraca plik systemowy z listą kont.

**Jak to rozpoznać:** w logach serwera WWW ciągi `../` lub ich zakodowane formy (`%2e%2e%2f`, `..%2f`), odwołania do plików systemowych (`/etc/passwd`, `C:\Windows\win.ini`) w parametrach adresu.

**Jak się bronić:** walidacja i normalizacja ścieżek, lista dozwolonych plików, uruchamianie aplikacji z kontem o minimalnych uprawnieniach i w odizolowanym katalogu, aktualne oprogramowanie serwera.
# Cryptographic attacks
**Ataki kryptograficzne** rzadko polegają na „złamaniu” szyfru siłą. Znacznie częściej wykorzystują **słabe lub przestarzałe algorytmy, złą konfigurację albo możliwość zmuszenia stron do użycia słabszej ochrony**. Dlatego w scenariuszach egzaminacyjnych kluczowe są słowa takie jak „starsza wersja protokołu”, „przestarzały algorytm skrótu” czy „ten sam skrót dla dwóch różnych plików”.
## Downgrade
***Downgrade attack*** (atak na obniżenie poziomu zabezpieczeń) polega na tym, że **atakujący zmusza dwie komunikujące się strony do użycia starszej, słabszej wersji protokołu lub słabszego algorytmu szyfrowania**, który potrafi już złamać albo obejść. Atakujący musi zwykle być „pośrodku” połączenia (ang. *on-path attack*).

Przykłady:
- **POODLE** (2014) – atak, który zmuszał przeglądarkę i serwer do powrotu do przestarzałego protokołu SSL 3.0, a następnie wykorzystywał jego słabość do odczytu fragmentów zaszyfrowanego ruchu;
- ***SSL stripping*** – atakujący przechwytuje próbę połączenia przez HTTPS i podsuwa ofierze wersję strony przez nieszyfrowane HTTP, a sam łączy się z prawdziwym serwerem przez HTTPS.

**Jak to rozpoznać:** połączenia zestawiane ze starszymi wersjami protokołów (SSL, TLS 1.0, TLS 1.1) mimo że obie strony obsługują nowsze, brak „kłódki” w przeglądarce na stronie, która zwykle jest szyfrowana, ostrzeżenia o słabych szyfrach.

**Jak się bronić:** wyłączenie obsługi przestarzałych protokołów i algorytmów po stronie serwera i klienta, mechanizm HSTS (ang. *HTTP Strict Transport Security*), który każe przeglądarce łączyć się z daną stroną wyłącznie przez HTTPS.
## Collision
**Kolizja skrótu** (ang. *hash collision*) to sytuacja, w której **dwa różne zestawy danych dają ten sam skrót** (wynik funkcji skrótu, ang. *hash*). Funkcja skrótu powinna działać jak „odcisk palca” danych, więc kolizja oznacza, że atakujący może podsunąć inny plik, certyfikat czy dokument z tym samym „odciskiem”, a system uzna go za oryginał.

W teorii kolizje istnieją w każdej funkcji skrótu, bo skrót ma stałą długość, a danych wejściowych jest nieskończenie wiele. W dobrej funkcji ich znalezienie jest jednak praktycznie niemożliwe. Problem pojawia się w przestarzałych algorytmach:
- **MD5** – kolizje można dziś wygenerować na zwykłym komputerze. Złośliwe oprogramowanie **Flame**, wykryte w 2012 r., wykorzystało kolizję MD5 do podrobienia certyfikatu Microsoftu i podszycia się pod aktualizacje Windows;
- **SHA-1** – w 2017 r. Google i instytut CWI Amsterdam pokazały pierwszą praktyczną kolizję (projekt *SHAttered*): dwa różne pliki PDF z tym samym skrótem SHA-1.

**Jak się bronić:** stosowanie współczesnych funkcji skrótu, takich jak SHA-256 czy SHA-3, i wycofanie MD5 oraz SHA-1 z podpisów cyfrowych i certyfikatów.
## Birthday
**Atak urodzinowy** (ang. *birthday attack*) to **sposób na znalezienie kolizji skrótu znacznie szybciej, niż wynikałoby to z intuicji**. Nazwa pochodzi od paradoksu urodzin: wystarczą 23 osoby w jednym pokoju, żeby prawdopodobieństwo, że dwie z nich obchodzą urodziny tego samego dnia, przekroczyło 50%.

Ta sama matematyka działa dla skrótów. Atakujący nie szuka pliku o z góry zadanym skrócie, tylko **dowolnej pary** plików o identycznym skrócie, a to jest znacznie łatwiejsze. Dla skrótu o długości *n* bitów wystarczy wygenerować około 2^(n/2) wariantów, a nie 2^n. Skrót 128-bitowy (MD5) daje więc w praktyce odporność rzędu zaledwie 2^64 prób.

Przykład: atakujący przygotowuje setki wersji uczciwej umowy i setki wersji nieuczciwej (różniących się np. spacjami), aż znajdzie parę o tym samym skrócie. Ofiara podpisuje cyfrowo wersję uczciwą, a podpis pasuje także do nieuczciwej.

**Jak się bronić:** dłuższe skróty (np. SHA-256, gdzie 2^128 prób jest poza zasięgiem), nowoczesne algorytmy oraz **sól kryptograficzna** (ang. *salt*) przy przechowywaniu haseł.
# Password attacks
**Ataki na hasła** pozostają jednym z najczęstszych sposobów przejęcia konta, bo wiele osób wciąż używa słabych haseł albo tego samego hasła w wielu serwisach. Egzamin wymienia dwie techniki, ale warto znać też techniki pokrewne: **atak słownikowy** (ang. *dictionary attack*), **tęczowe tablice** (ang. *rainbow tables*) i ***credential stuffing***, czyli logowanie się w kolejnych serwisach parami login–hasło wykradzionymi z innych wycieków.
## Spraying
***Password spraying*** to **atak, w którym napastnik próbuje jednego lub kilku popularnych haseł na bardzo wielu kontach jednocześnie**, zamiast wielu haseł na jednym koncie. Przykładowo: hasło `Zima2026!` sprawdzane po kolei na 5000 kontach w firmie, a po godzinie hasło `Grudzien2026!`.

Ponieważ każde konto dostaje tylko jedną lub dwie błędne próby, atak **omija mechanizm blokady konta** (ang. *account lockout*). Wystarczy jednak, że kilka osób w firmie użyło przewidywalnego hasła, aby napastnik uzyskał dostęp.

**Jak to rozpoznać:** wiele nieudanych logowań na **różne konta** z jednego adresu IP lub małej grupy adresów, mniej więcej w tym samym czasie i z tym samym hasłem.

**Jak się bronić:** MFA, zakaz popularnych i przewidywalnych haseł (listy haseł zakazanych), monitorowanie nieudanych logowań w skali całej organizacji, a nie pojedynczego konta.
## Brute force
***Brute force*** to **atak, w którym napastnik sprawdza po kolei wszystkie możliwe kombinacje znaków, aż trafi na właściwe hasło**. Zawsze prowadzi do celu, ale czas zależy od długości i złożoności hasła: krótkie hasło złożone z samych cyfr można złamać w ułamku sekundy, a złamanie długiego hasła wielowyrazowego jest w praktyce niewykonalne.

Ważne jest rozróżnienie:
- **atak *online*** – próby logowania wykonywane bezpośrednio na działającym systemie (formularz logowania, VPN, RDP). Spowalnia go sieć, a zatrzymują limity prób i blokada konta.
- **atak *offline*** – atakujący ma już wykradzioną bazę skrótów haseł i łamie je na własnym sprzęcie, bez żadnych limitów, często z użyciem kart graficznych. Tu z pomocą przychodzą **tęczowe tablice**, czyli gotowe zestawienia haseł i ich skrótów.

**Jak to rozpoznać:** bardzo wiele nieudanych logowań **na jedno konto** w krótkim czasie, często zakończonych blokadą konta (w systemie Windows m.in. zdarzenia o identyfikatorach 4625 – nieudane logowanie i 4740 – blokada konta).

**Jak się bronić:** długie hasła lub hasła wielowyrazowe, MFA, limity prób i opóźnienia po błędnych logowaniach, blokada konta, a przy przechowywaniu haseł – sól kryptograficzna i funkcje celowo spowalniające obliczanie skrótu (ang. *key stretching*), np. bcrypt czy Argon2.
# Indicators
**Wskaźniki złośliwej aktywności** to **sygnały w systemach, logach i zachowaniu użytkowników, które mogą świadczyć o trwającym ataku lub naruszeniu bezpieczeństwa**. Pojedynczy wskaźnik rzadko jest dowodem. To raczej powód, żeby przyjrzeć się sprawie bliżej i poszukać kolejnych śladów. W praktyce szuka ich analityk SOC (ang. *Security Operations Center*), korzystając m.in. z systemu SIEM (ang. *Security Information and Event Management*), który zbiera i koreluje logi z całej organizacji.

Na egzaminie zadanie zwykle brzmi: „Na podstawie opisu wskaż, który wskaźnik występuje” albo „Co najprawdopodobniej się stało?”.
## Account lockout
**Blokada konta** (ang. *account lockout*) to mechanizm, który **czasowo lub trwale blokuje konto po przekroczeniu dozwolonej liczby nieudanych logowań**. Sama w sobie jest zabezpieczeniem, ale jej pojawienie się jest ważnym wskaźnikiem.

Co może oznaczać:
- ktoś próbuje odgadnąć hasło (*brute force*);
- napastnik **celowo blokuje konta**, np. kluczowym pracownikom przed ważnym wydarzeniem, czyli przeprowadza atak odmowy usługi na konkretne osoby;
- użytkownik zmienił hasło, a stare wciąż jest zapisane w telefonie czy innej aplikacji. To częsty fałszywy alarm (ang. *false positive*).

Przykład scenariusza: użytkownik zgłasza do działu IT, że rano nie może się zalogować, choć nie podawał błędnego hasła. To sygnał, że ktoś inny próbował zalogować się na jego konto.
## Concurrent session usage
**Równoczesne sesje** (ang. *concurrent session usage*) to sytuacja, w której **to samo konto jest jednocześnie aktywne w kilku miejscach, choć nie powinno**. Przykład: pracownik jest zalogowany na swoim komputerze w biurze w Łodzi, a w tym samym czasie jego konto loguje się do poczty z innego kraju.

Może to oznaczać przejęcie hasła albo kradzież ciasteczka sesyjnego (*session hijacking*). Trzeba jednak pamiętać o uzasadnionych przypadkach: wiele osób jest zalogowanych jednocześnie na komputerze i telefonie. Wskaźnik staje się istotny, gdy sesje pochodzą z niepasujących lokalizacji, urządzeń lub dotyczą kont, które z zasady nie powinny mieć kilku sesji (np. konta administracyjne).
## Blocked content
**Blokada treści** (ang. *blocked content*) to wskaźnik, który działa w dwie strony:
- **zabezpieczenia blokują coś podejrzanego** – firewall, serwer proxy, filtr poczty czy antywirus zatrzymuje próbę połączenia ze znanym złośliwym adresem albo pobrania szkodliwego pliku. Pojedyncza blokada to sukces obrony, ale seria blokad z jednego komputera sugeruje, że jest już zainfekowany i próbuje skontaktować się z serwerem atakującego (ang. *command and control*, C2);
- **złośliwe oprogramowanie blokuje zabezpieczenia** – szkodnik uniemożliwia aktualizację systemu lub antywirusa, blokuje dostęp do stron producentów oprogramowania zabezpieczającego albo wyłącza narzędzia diagnostyczne. Jeśli komputer nagle nie może pobrać łatek, warto ustalić przyczynę.
## Impossible travel
***Impossible travel*** (dosłownie: niemożliwa podróż) to **logowania na to samo konto z miejsc tak odległych, że nikt nie zdążyłby przemieścić się między nimi w tak krótkim czasie**. Przykład: logowanie z Warszawy o 9:00, a o 9:20 z Singapuru.

Systemy bezpieczeństwa, np. usługi chmurowe Microsoft czy Google, potrafią automatycznie wykrywać takie przypadki na podstawie lokalizacji adresu IP. Najczęściej oznaczają przejęte dane logowania. Źródłem fałszywych alarmów bywa jednak **VPN** (ang. *Virtual Private Network*) lub usługi chmurowe, przez które ruch użytkownika wychodzi z innego kraju.
## Resource consumption
**Nietypowe zużycie zasobów** (ang. *resource consumption*) to **gwałtowny lub stały wzrost obciążenia procesora, pamięci, dysku albo sieci bez uzasadnienia w normalnej pracy**. Możliwe przyczyny:
- **koparka kryptowalut** (ang. *cryptominer*), która po cichu wykorzystuje moc obliczeniową serwera lub komputera;
- **eksfiltracja danych**, czyli duży ruch wychodzący do nieznanego adresu, np. w nocy;
- **ransomware**, które intensywnie odczytuje i zapisuje pliki podczas szyfrowania;
- udział zainfekowanego urządzenia w botnecie i atakach DDoS.

Żeby zauważyć odchylenie, trzeba wiedzieć, co jest normalne. Dlatego monitorowanie opiera się na **punkcie odniesienia** (ang. *baseline*), czyli typowym poziomie obciążenia dla danego systemu.
## Resource inaccessibility
**Niedostępność zasobów** (ang. *resource inaccessibility*) to sytuacja, w której **użytkownicy nagle nie mogą korzystać z plików, systemów lub usług, które powinny działać**. Przykłady:
- pliki mają zmienione rozszerzenia i nie dają się otworzyć, a w folderach pojawia się notatka z żądaniem okupu – typowy objaw ransomware;
- strona internetowa lub usługa nie odpowiada z powodu ataku DDoS;
- użytkownik nie może zalogować się na własne konto, bo napastnik zmienił hasło;
- serwer jest niedostępny, bo jego dysk zapełniły dane przygotowane do wykradzenia.

Oczywiście niedostępność częściej wynika z awarii niż z ataku. Wskaźnikiem złośliwej aktywności staje się wtedy, gdy towarzyszą jej inne sygnały albo gdy nie ma technicznego wyjaśnienia.
## Out-of-cycle logging
**Logowanie poza cyklem** (ang. *out-of-cycle logging*) to **zdarzenia w logach, które pojawiają się w nietypowym czasie lub poza ustalonym harmonogramem**. Przykłady:
- konto administratora aktywne o 3:00 w nocy, choć administratorzy pracują w dzień;
- logowanie pracownika w czasie jego urlopu;
- zadanie kopii zapasowej albo aktualizacji uruchomione poza zaplanowanym oknem serwisowym;
- seria wpisów w logu systemu, który zwykle zapisuje zdarzenia raz na dobę.

Takie wpisy mogą oznaczać, że ktoś korzysta z konta lub systemu w czasie, kiedy liczy na brak nadzoru.
## Published/documented
**Wskaźnik „opublikowane/udokumentowane”** (ang. *published/documented*) oznacza, że **informacja o ataku lub wycieku pochodzi ze źródła zewnętrznego**, zanim organizacja sama go wykryła. Przykłady:
- dane klientów albo dokumenty firmy pojawiają się na forum w *darknecie* lub na stronie, na której grupa ransomware publikuje dane ofiar (ang. *leak site*);
- dziennikarz, badacz bezpieczeństwa lub CERT Polska (zespół reagowania na incydenty komputerowe) informuje firmę o wycieku;
- dostawca oprogramowania publikuje informację o podatności, która była już wykorzystywana w ataku, i opisuje jej wskaźniki (IOC, ang. *Indicators of Compromise*), które pasują do zdarzeń w naszej sieci.

To jeden z najbardziej niepokojących wskaźników, bo oznacza, że atak już się wydarzył, a obrona go nie zauważyła.
## Missing logs
**Brakujące logi** (ang. *missing logs*) to **luki w zapisach zdarzeń: brak wpisów z określonego okresu, nagle skrócone pliki logów albo całkowicie wyczyszczony dziennik**. Doświadczony napastnik często usuwa ślady swojej obecności, a najprościej zrobić to, kasując logi.

Przykłady:
- w dzienniku zabezpieczeń Windows pojawia się zdarzenie 1102, czyli informacja, że dziennik został wyczyszczony;
- w logach serwera brakuje kilku godzin, choć serwer cały czas działał;
- usługa wysyłająca logi do systemu SIEM przestaje działać.

Dlatego logi warto przesyłać na bieżąco do osobnego, centralnego systemu (np. SIEM), do którego atakujący nie ma dostępu. Wtedy nawet wyczyszczenie logów na zaatakowanym serwerze nie usuwa śladów.
# Materiały źródłowe
- [Professor Messer’s CompTIA SY0-701 Security+ Training Course](https://www.professormesser.com/security-plus/sy0-701/sy0-701-video/sy0-701-comptia-security-plus-course/)
- [CompTIA Security+ Study Guide SY0-701, Mike Chapple, David Seidl](https://www.amazon.com/CompTIA-Security-Study-Practice-Questions/dp/1394211414)
- [Fileless malware attacks explained (with examples)](https://www.comparitech.com/blog/information-security/fileless-malware-attacks/)
- [Wprowadzenie do systemów IDS](https://sekurak.pl/wprowadzenie-do-systemow-ids/)
- [Co to jest IDS?](https://kapitanhack.pl/2020/04/09/akronimy/co-to-jest-ids/)
- [OWASP: SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
- [OWASP: Path Traversal](https://owasp.org/www-community/attacks/Path_Traversal)
- [OWASP: Cross Site Request Forgery (CSRF)](https://owasp.org/www-community/attacks/csrf)
- [CVE-2021-34527 (PrintNightmare)](https://www.cve.org/CVERecord?id=CVE-2021-34527)
- [Capital One: Information on the 2019 cyber incident](https://www.capitalone.com/digital/facts2019/)
- [SHAttered – pierwsza praktyczna kolizja SHA-1](https://shattered.io/)
- [MITRE ATT&CK: Password Spraying (T1110.003)](https://attack.mitre.org/techniques/T1110/003/)
- [MITRE ATT&CK: Clear Windows Event Logs (T1070.001)](https://attack.mitre.org/techniques/T1070/001/)
