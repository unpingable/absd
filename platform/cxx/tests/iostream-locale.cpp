#include <iomanip>
#include <iostream>
#include <locale>
#include <sstream>

int main() {
    const std::locale classic = std::locale::classic();
    std::istringstream input("12.5");
    input.imbue(classic);
    double value = 0;
    if (!(input >> value) || value != 12.5 ||
        std::use_facet<std::numpunct<char>>(classic).decimal_point() != '.')
        return 1;

    std::ostringstream output;
    output.imbue(classic);
    output << std::fixed << std::setprecision(2) << value;
    if (output.str() != "12.50")
        return 2;
    std::cout << "iostream C locale " << output.str() << std::endl;
    return std::cout ? 0 : 3;
}
