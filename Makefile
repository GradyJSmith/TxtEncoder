all:
	g++ -std=c++23 -Wall -Wextra -O2 -fPIE -pie -s main.cpp base64.cpp crypto.cpp -o txt_enc
	#Uncomment the one bellow and comment out the one above for a more generic executable for all Linux distributions. The one above is specifically designed for Arch Linux, but as far as I know, it works on other distributions.
	#g++ -std=c++23 -static -O2 -s main.cpp base64.cpp crypto.cpp -o txt_enc-linux-x86_64

clean:
	rm -f txt_enc
