# macOS Objective-C

{{#include ../../banners/hacktricks-training.md}}

## Objective-C

> [!CAUTION]
> Objective-C में लिखे प्रोग्राम [Mach-O बाइनरी](macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md) में कंपाइल होने पर अपने रनटाइम मेटाडेटा को बनाए रखते हैं। इसमें क्लास और मेथड के नाम, मेथड के टाइप एन्कोडिंग तथा इंस्टेंस वेरिएबल के नाम और टाइप शामिल हैं। Objective-C का डायनमिक रनटाइम इस जानकारी का उपयोग करता है। <sup>[[1]](#references)</sup>

आप यह जानकारी [**class-dump**](https://github.com/nygard/class-dump) का उपयोग करके प्राप्त कर सकते हैं:

```bash
class-dump Kindle.app
```
ध्यान दें कि इन names को binary की reversing को अधिक कठिन बनाने के लिए obfuscated किया जा सकता है।

## Classes, Methods और Objects

### Interface, Properties और Methods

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

### **Class**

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

### **Object और Call Method**

इंस्टेंस बनाने के लिए **`alloc`** ऑब्जेक्ट के लिए मेमोरी आवंटित करता है और उसे शून्य से आरंभ करता है। फिर **`init`** मेथड ऑब्जेक्ट की प्रारंभिक स्थिति तय करता है। <sup>[[2]](#references)</sup>

```objectivec
// Something like this:
MyVehicle *newVehicle = [[MyVehicle alloc] init];

// Which is usually expressed as:
MyVehicle *newVehicle = [MyVehicle new];

// To call a method
// [myClassInstance nameOfTheMethodFirstParam:param1 secondParam:param2]
[newVehicle addWheels:4];
```

### **Class Methods**

Class methods को **plus sign** (+) से define किया जाता है, न कि hyphen (-) से, जिसका उपयोग instance methods के साथ किया जाता है। जैसे **NSString** class method **`stringWithString`**:

```objectivec
+ (id)stringWithString:(NSString *)aString;
```

### <span class="translation-source-anchor" id="setter--getter"></span>गुण पढ़ने और सेट करने की विधियाँ

डॉट नोटेशन या सीधे एक्सेसर मेथड कॉल करके प्रॉपर्टी **सेट** कर सकते हैं और **पढ़** सकते हैं:

```objectivec
// Set
newVehicle.numberOfWheels = 2;
[newVehicle setNumberOfWheels:3];

// Get
NSLog(@"Number of wheels: %i", newVehicle.numberOfWheels);
NSLog(@"Number of wheels: %i", [newVehicle numberOfWheels]);
```

### **Instance Variables**

एक्सेसर मेथड की जगह, क्लास के अंदर का कोड प्रॉपर्टी के लिए बनाए गए इंस्टेंस वेरिएबल का उपयोग कर सकता है। डिफ़ॉल्ट रूप से उसके नाम में प्रॉपर्टी के नाम के पहले अंडरस्कोर होता है:

```objectivec
- (void)makeLongTruck {
    _numberOfWheels = +10000;
    NSLog(@"Number of wheels: %i", self.numberOfWheels);
}
```

### <span class="translation-source-anchor" id="protocols"></span>प्रोटोकॉल

प्रोटोकॉल ऐसी मेथड घोषणाएँ करते हैं जो किसी ख़ास क्लास पदानुक्रम पर निर्भर नहीं होतीं। प्रोटोकॉल अपनाने वाली क्लास को उसके अनिवार्य मेथड लागू करने होते हैं। <sup>[[2]](#references)</sup>

प्रोटोकॉल के मेथड डिफ़ॉल्ट रूप से **अनिवार्य** होते हैं। `@required` इसे स्पष्ट करता है और `@optional` बाद की घोषणाओं को वैकल्पिक बनाता है।

```objectivec
@protocol myNewProtocol
- (void) method1; //mandatory
@required
- (void) method2; //mandatory
@optional
- (void) method3; //optional
@end
```

### सभी एक साथ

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

### मूलभूत Classes

#### String

```objectivec
// NSString
NSString *bookTitle = @"The Catcher in the Rye";
NSString *bookAuthor = [[NSString alloc] initWithCString:"J.D. Salinger" encoding:NSUTF8StringEncoding];
NSString *bookPublicationYear = [NSString stringWithCString:"1951" encoding:NSUTF8StringEncoding];
```

`NSString` के इंस्टेंस **अपरिवर्तनीय** होते हैं। सामग्री जोड़ने पर एक नई स्ट्रिंग बनती है।

```objectivec
NSString *bookDescription = [NSString stringWithFormat:@"%@ by %@ was published in %@", bookTitle, bookAuthor, bookPublicationYear];
```
या आप **mutable** string class का भी उपयोग कर सकते हैं:

```objectivec
NSMutableString *mutableString = [NSMutableString stringWithString:@"The book "];
[mutableString appendString:bookTitle];
[mutableString appendString:@" was written by "];
[mutableString appendString:bookAuthor];
[mutableString appendString:@" and published in "];
[mutableString appendString:bookPublicationYear];
```

#### संख्या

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

#### Array, Sets और Dictionary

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

### Blocks

ब्लॉक ऐसे क्लोज़र होते हैं जिनमें चलने वाला कोड और उसके द्वारा कैप्चर की गई स्थिति साथ रहती है। दूसरी भाषाओं के लैम्ब्डा की तरह, ब्लॉक को आर्ग्युमेंट के रूप में पास कर सकते हैं और कलेक्शन में रख सकते हैं। <sup>[[2]](#references)</sup>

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
functions में **parameter के रूप में उपयोग किए जाने वाले block type को define करना** भी संभव है:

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

### फ़ाइलें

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

फ़ाइलों को `NSString` पाथ के बजाय `NSURL` ऑब्जेक्ट से भी प्रबंधित कर सकते हैं। Foundation की कई API के समकक्ष मेथड के नाम में `Path` की जगह `URL` होता है, जैसे `copyItemAtURL:toURL:error:`। Apple फ़ाइल सिस्टम में स्थानों के लिए URL की सलाह देता है, क्योंकि उनका आंतरिक रूप अधिक कुशल है। <sup>[[3]](#references)</sup>

```objectivec
NSURL *sourceURL = [NSURL fileURLWithPath:@"/path/to/file1.txt"];
NSURL *destinationURL = [NSURL fileURLWithPath:@"/path/to/file2.txt"];

if ([fileManager copyItemAtURL:sourceURL toURL:destinationURL error:nil]) {
    NSLog(@"Copy successful");
}
```

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Apple Developer - Objective-C runtime](https://developer.apple.com/documentation/objectivec/objective-c_runtime)
- [2] [Apple - Programming with Objective-C](https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/ProgrammingWithObjectiveC/)
- [3] [Apple Developer - FileManager](https://developer.apple.com/documentation/foundation/filemanager)

{{#include ../../banners/hacktricks-training.md}}
