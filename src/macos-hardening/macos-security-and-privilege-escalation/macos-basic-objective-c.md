# macOS Objective-C

{{#include ../../banners/hacktricks-training.md}}

## Objective-C

> [!CAUTION]
> Los programas escritos en Objective-C conservan los metadatos de ejecución al compilarse en [binarios Mach-O](macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md). Estos incluyen los nombres de las clases y los métodos, las codificaciones de tipos de los métodos y los nombres y tipos de las variables de instancia. El entorno de ejecución dinámico de Objective-C utiliza esos datos. <sup>[[1]](#references)</sup>

Puedes obtener esta información usando [**class-dump**](https://github.com/nygard/class-dump):

```bash
class-dump Kindle.app
```
Ten en cuenta que estos nombres podrían ofuscarse para dificultar el reversing del binario.

## Clases, Métodos y Objetos

### Interfaz, Propiedades y Métodos

```objectivec
// Declare the interface of the class
@interface MyVehicle : NSObject

// Declare the properties
@property (copy) NSString *vehicleType;
@property int numberOfWheels;

// Declare the methods
- (void)startEngine;
- (void)addWheels:(int)value;

@end
```

### **Clase**

```objectivec
@implementation MyVehicle

// No need to indicate the properties, only define methods

- (void)startEngine {
    NSLog(@"Engine started");
}

- (void)addWheels:(int)value {
    self.numberOfWheels += value;
}

@end
```

### **Método de objeto y llamada**

Al crear una instancia, **`alloc`** reserva la memoria del objeto y la inicializa a cero. Después, un método **`init`** establece el estado inicial del objeto. <sup>[[2]](#references)</sup>

```objectivec
// Something like this:
MyVehicle *newVehicle = [[MyVehicle alloc] init];

// Which is usually expressed as:
MyVehicle *newVehicle = [MyVehicle new];

// To call a method
// [myClassInstance nameOfTheMethodFirstParam:param1 secondParam:param2]
[newVehicle addWheels:4];
```

### **Métodos de clase**

Los métodos de clase se definen con el **signo más** (+), no con el guion (-) que se utiliza con los métodos de instancia. Como el método de clase **`stringWithString`** de la clase **NSString**:

```objectivec
+ (id)stringWithString:(NSString *)aString;
```

### <span class="translation-source-anchor" id="setter--getter"></span>Métodos de lectura y escritura de propiedades

Las propiedades se pueden **establecer** y **leer** con la notación de punto o llamando directamente a sus métodos de acceso:

```objectivec
// Set
newVehicle.numberOfWheels = 2;
[newVehicle setNumberOfWheels:3];

// Get
NSLog(@"Number of wheels: %i", newVehicle.numberOfWheels);
NSLog(@"Number of wheels: %i", [newVehicle numberOfWheels]);
```

### **Variables de instancia**

Como alternativa a los métodos de acceso, el código de la propia clase puede usar la variable de instancia sintetizada para una propiedad. Por defecto, su nombre es el de la propiedad con un guion bajo al principio:

```objectivec
- (void)makeLongTruck {
    _numberOfWheels = +10000;
    NSLog(@"Number of wheels: %i", self.numberOfWheels);
}
```

### Protocolos

Los protocolos declaran métodos independientes de una jerarquía de clases concreta. Una clase que adopta un protocolo debe implementar sus métodos obligatorios. <sup>[[2]](#references)</sup>

Los métodos de un protocolo son **obligatorios** por defecto. `@required` lo indica de forma explícita y `@optional` marca las declaraciones siguientes como opcionales.

```objectivec
@protocol myNewProtocol
- (void) method1; //mandatory
@required
- (void) method2; //mandatory
@optional
- (void) method3; //optional
@end
```

### Todo junto

```objectivec
// gcc -framework Foundation test_obj.m -o test_obj
#import <Foundation/Foundation.h>

@protocol myVehicleProtocol
- (void) startEngine; //mandatory
@required
- (void) addWheels:(int)value; //mandatory
@optional
- (void) makeLongTruck; //optional
@end

@interface MyVehicle : NSObject <myVehicleProtocol>

@property int numberOfWheels;

- (void)startEngine;
- (void)addWheels:(int)value;
- (void)makeLongTruck;

@end

@implementation MyVehicle : NSObject

- (void)startEngine {
    NSLog(@"Engine started");
}

- (void)addWheels:(int)value {
    self.numberOfWheels += value;
}

- (void)makeLongTruck {
    _numberOfWheels = +10000;
    NSLog(@"Number of wheels: %i", self.numberOfWheels);
}

@end

int main(void) {
    @autoreleasepool {
        MyVehicle *mySuperCar = [MyVehicle new];
        [mySuperCar startEngine];
        mySuperCar.numberOfWheels = 4;
        NSLog(@"Number of wheels: %i", mySuperCar.numberOfWheels);
        [mySuperCar setNumberOfWheels:3];
        NSLog(@"Number of wheels: %i", mySuperCar.numberOfWheels);
        [mySuperCar makeLongTruck];
    }
    return 0;
}
```

### Clases básicas

#### String

```objectivec
// NSString
NSString *bookTitle = @"The Catcher in the Rye";
NSString *bookAuthor = [[NSString alloc] initWithCString:"J.D. Salinger" encoding:NSUTF8StringEncoding];
NSString *bookPublicationYear = [NSString stringWithCString:"1951" encoding:NSUTF8StringEncoding];
```

Las instancias de `NSString` son **inmutables**. Al añadir contenido se crea una cadena nueva.

```objectivec
NSString *bookDescription = [NSString stringWithFormat:@"%@ by %@ was published in %@", bookTitle, bookAuthor, bookPublicationYear];
```
O también podrías usar una clase de cadenas **mutable**:

```objectivec
NSMutableString *mutableString = [NSMutableString stringWithString:@"The book "];
[mutableString appendString:bookTitle];
[mutableString appendString:@" was written by "];
[mutableString appendString:bookAuthor];
[mutableString appendString:@" and published in "];
[mutableString appendString:bookPublicationYear];
```

#### Número

```objectivec
// character literals.
NSNumber *theLetterZ = @'Z'; // equivalent to [NSNumber numberWithChar:'Z']

// integral literals.
NSNumber *fortyTwo = @42; // equivalent to [NSNumber numberWithInt:42]
NSNumber *fortyTwoUnsigned = @42U; // equivalent to [NSNumber numberWithUnsignedInt:42U]
NSNumber *fortyTwoLong = @42L; // equivalent to [NSNumber numberWithLong:42L]
NSNumber *fortyTwoLongLong = @42LL; // equivalent to [NSNumber numberWithLongLong:42LL]

// floating point literals.
NSNumber *piFloat = @3.141592654F; // equivalent to [NSNumber numberWithFloat:3.141592654F]
NSNumber *piDouble = @3.1415926535; // equivalent to [NSNumber numberWithDouble:3.1415926535]

// BOOL literals.
NSNumber *yesNumber = @YES; // equivalent to [NSNumber numberWithBool:YES]
NSNumber *noNumber = @NO; // equivalent to [NSNumber numberWithBool:NO]
```

#### Arrays, conjuntos y diccionarios

```objectivec
// Immutable arrays
NSArray *colorsArray1 = [NSArray arrayWithObjects:@"red", @"green", @"blue", nil];
NSArray *colorsArray2 = @[@"yellow", @"cyan", @"magenta"];
NSArray *colorsArray3 = @[firstColor, secondColor, thirdColor];

// Mutable arrays
NSMutableArray *mutColorsArray = [NSMutableArray array];
[mutColorsArray addObject:@"red"];
[mutColorsArray addObject:@"green"];
[mutColorsArray addObject:@"blue"];
[mutColorsArray addObject:@"yellow"];
[mutColorsArray replaceObjectAtIndex:0 withObject:@"purple"];

// Immutable sets
NSSet *fruitsSet1 = [NSSet setWithObjects:@"apple", @"banana", @"orange", nil];
NSSet *fruitsSet2 = [NSSet setWithArray:@[@"apple", @"banana", @"orange"]];

// Mutable sets
NSMutableSet *mutFruitsSet = [NSMutableSet setWithObjects:@"apple", @"banana", @"orange", nil];
[mutFruitsSet addObject:@"grape"];
[mutFruitsSet removeObject:@"apple"];


// Dictionary
NSDictionary *fruitColorsDictionary = @{
    @"apple" : @"red",
    @"banana" : @"yellow",
    @"orange" : @"orange",
    @"grape" : @"purple"
};

// In dictionaryWithObjectsAndKeys you specify the value and then the key:
NSDictionary *fruitColorsDictionary2 = [NSDictionary dictionaryWithObjectsAndKeys:
    @"red", @"apple",
    @"yellow", @"banana",
    @"orange", @"orange",
    @"purple", @"grape",
nil];

// Mutable dictionary
NSMutableDictionary *mutFruitColorsDictionary = [NSMutableDictionary dictionaryWithDictionary:fruitColorsDictionary];
[mutFruitColorsDictionary setObject:@"green" forKey:@"apple"];
[mutFruitColorsDictionary removeObjectForKey:@"grape"];
```

### Bloques

Los bloques son clausuras que agrupan código ejecutable y el estado que capturan. Se pueden pasar como argumentos y almacenar en colecciones, de forma similar a las lambdas de otros lenguajes. <sup>[[2]](#references)</sup>

```objectivec
returnType (^blockName)(argumentType1, argumentType2, ...) = ^(argumentType1 param1, argumentType2 param2, ...){
    //Perform operations here
};

// For example

int (^suma)(int, int) = ^(int a, int b){
    return a+b;
};
NSLog(@"3+4 = %d", suma(3,4));
```
También es posible **definir un tipo de bloque que se utilice como parámetro** en funciones:

```objectivec
// Define the block type
typedef void (^callbackLogger)(void);

// Create a block with the block type
callbackLogger myLogger = ^{
    NSLog(@"%@", @"This is my block");
};

// Use it inside a function as a param
void genericLogger(callbackLogger blockParam) {
    NSLog(@"%@", @"This is my function");
    blockParam();
}
genericLogger(myLogger);

// Call it inline
genericLogger(^{
    NSLog(@"%@", @"This is my second block");
});
```

### Archivos

```objectivec
// Manager to manage files
NSFileManager *fileManager = [NSFileManager defaultManager];

// Check if file exists:
if ([fileManager fileExistsAtPath:@"/path/to/file.txt" ] == YES) {
    NSLog (@"File exists");
}

// copy files
if ([fileManager copyItemAtPath: @"/path/to/file1.txt" toPath: @"/path/to/file2.txt" error:nil] == YES) {
    NSLog (@"Copy successful");
}

// Check if the content of 2 files match
if ([fileManager contentsEqualAtPath:@"/path/to/file1.txt" andPath:@"/path/to/file2.txt"] == YES) {
    NSLog (@"File contents match");
}

// Delete file
if ([fileManager removeItemAtPath:@"/path/to/file1.txt" error:nil]) {
    NSLog(@"Removed successfully");
}
```

También se pueden gestionar archivos con objetos `NSURL` en lugar de rutas `NSString`. Muchas API de Foundation ofrecen métodos equivalentes con `URL` en lugar de `Path` en el nombre, como `copyItemAtURL:toURL:error:`. Apple recomienda usar URL para las ubicaciones del sistema de archivos porque su representación interna es más eficiente. <sup>[[3]](#references)</sup>

```objectivec
NSURL *sourceURL = [NSURL fileURLWithPath:@"/path/to/file1.txt"];
NSURL *destinationURL = [NSURL fileURLWithPath:@"/path/to/file2.txt"];

if ([fileManager copyItemAtURL:sourceURL toURL:destinationURL error:nil]) {
    NSLog(@"Copy successful");
}
```

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Apple Developer - Objective-C runtime](https://developer.apple.com/documentation/objectivec/objective-c_runtime)
- [2] [Apple - Programming with Objective-C](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/ProgrammingWithObjectiveC/)
- [3] [Apple Developer - FileManager](https://developer.apple.com/documentation/foundation/filemanager)

{{#include ../../banners/hacktricks-training.md}}
