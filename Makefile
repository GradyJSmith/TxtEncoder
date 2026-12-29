all:
	g++ -std=c++23 -Wall -Wextra -O2 -fPIE -pie -s main.cpp base64.cpp crypto.cpp -o txt_enc

clean:
	rm -f txt_enc
